using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetLabs;

namespace NetLabsHome;

/// <summary>
/// The DNS filter: Net Labs' DnsServer on this server's addresses, for the home network (Store.Allows), with the lists
/// and custom rules of the settings, the lists downloaded again once a day, the dashboard's numbers saved every 5
/// minutes, every query in the log on disk, counts and names per device, its local records, and a pause. A port 53
/// that can't be opened is reported, not fatal: the interface still runs. A new address of the server is listened on
/// within a minute.
/// </summary>
public sealed class DnsFilter(Store store) : BackgroundService
{
    readonly DnsServer server = new(Parse(store.Config.Upstreams) is { Length: > 0 } u ? u : [new(IPAddress.Parse("1.1.1.1"))])
    {
        ServFailWhenNoAnswer = true,   // a device whose only server this is shouldn't wait for nothing
        Cache = new(),
    };

    // A server that doesn't read any more (written by hand in the settings file) is left out, not fatal.
    static Upstream[] Parse(IEnumerable<string> texts) => texts.Select(t =>
    {
        try { return Upstream.Parse(t); } catch (FormatException x) { Console.WriteLine("Upstream left out: " + x.Message); return null; }
    }).OfType<Upstream>().ToArray();
    readonly ConcurrentDictionary<IPAddress, Device> devices = new();
    readonly SemaphoreSlim fetching = new(1, 1);
    readonly QueryLog queryLog = new();
    int rebuilds;
    Rules built = new();
    volatile Dictionary<string, Record> records = [];
    Timer? resume;

    public DnsStats Stats { get; } = DnsStats.Load();
    public bool Running { get; private set; }
    public string? Error { get; private set; }
    public IReadOnlyList<IPAddress> Listening { get; private set; } = [];
    public bool Fetching => fetching.CurrentCount == 0;
    public DnsServer Server => server;
    public IEnumerable<(IPAddress Address, Device Counts)> Devices => devices.Select(d => (d.Key, d.Value));
    /// <summary>The rules of the lists and custom rules, in use or not (paused).</summary>
    public int RuleCount => built.Count;

    public sealed class Device
    {
        public long Queries, Blocked;
        public DateTime Last;
        /// <summary>Its name on the network, asked of this server's resolver (the router knows the names it gave out).</summary>
        public string? Host;
    }

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        server.Allow = store.Allows;
        server.Stats = Stats;
        server.Local = Local;
        server.Answered += e =>
        {
            var address = e.Client ?? IPAddress.None;
            var d = devices.GetOrAdd(address, _ => new Device());
            if (Interlocked.Increment(ref d.Queries) == 1) _ = LookUp(address);   // a device new to this run
            if (e.IsBlocked) Interlocked.Increment(ref d.Blocked);
            d.Last = e.Time;
            queryLog.Add(e);
        };
        QueryLog.Days = store.Read(c => c.LogDays);
        _ = queryLog.Run(stop);
        SetRecords(store.Read(c => c.LocalRecords));
        if (store.Read(c => c.PausedUntil) is { } until) Pause(until);
        await Rebuild();   // from the copies already downloaded; the refresh below brings what's new
        Listen();
        _ = Refresh(onlyOld: true);
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        for (int tick = 1; await Wait(timer, stop); tick++)
        {
            Listen();                                           // the server's addresses changed (DHCP, a new interface)
            if (tick % 5 == 0) Stats.Save();
            if (tick % 60 == 0) _ = Refresh(onlyOld: true);   // hourly: the lists a day old, as Net Labs does
        }
    }

    static async Task<bool> Wait(PeriodicTimer timer, CancellationToken stop)
    {
        try { return await timer.WaitForNextTickAsync(stop); }
        catch (OperationCanceledException) { return false; }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        server.Dispose();
        Stats.Save();
    }

    public static int Port => int.TryParse(Environment.GetEnvironmentVariable("NETLABS_HOME_DNS_PORT"), out int p) && p is > 0 and < 65536 ? p : 53;

    List<IPAddress> wanted = [];
    string? reported;

    /// <summary>
    /// Listens on the server's addresses: all again when they changed, else only those that couldn't be opened before
    /// (an IPv6 address the network is still checking), so the others never stop answering.
    /// </summary>
    void Listen()
    {
        var want = Addresses();
        if (!want.SequenceEqual(wanted)) { server.Close(); Listening = []; wanted = want; }
        var opened = Listening.ToList();
        SocketException? first = null;
        foreach (var a in want.Except(opened).ToList())
            try { server.Start([a], Port); opened.Add(a); }
            catch (SocketException x) { first ??= x; }
        Listening = want.Where(opened.Contains).ToList();
        Running = Listening.Count > 0;
        Error = Running ? null : first is null ? "This server has no address to answer on." : first.SocketErrorCode switch
        {
            SocketError.AddressAlreadyInUse => $"Port {Port} is taken by another DNS server on this machine (dnsmasq, Pi-hole, AdGuard Home, or a container publishing {Port} on every address).",
            SocketError.AccessDenied => $"No right to open port {Port}: run Net Labs Home as its service (systemctl start netlabs-home), which has it.",
            _ => $"Port {Port} couldn't be opened: {first.Message}",
        };
        var missing = want.Except(Listening).ToList();
        string report = Running ? $"DNS on port {Port}: {string.Join(", ", Listening)}" + (missing.Count > 0 ? $" (not on {string.Join(", ", missing)}: {first?.SocketErrorCode})" : "") : "DNS: " + Error;
        if (report != reported) Console.WriteLine(reported = report);
    }

    /// <summary>
    /// Where to listen. In Docker (NETLABS_HOME_BIND=any) every address: the container has its own. On a host, each of
    /// its own addresses, never the wildcard: systemd-resolved holds 127.0.0.53:53, and 0.0.0.0:53 would collide with it.
    /// </summary>
    static List<IPAddress> Addresses()
    {
        if (Environment.GetEnvironmentVariable("NETLABS_HOME_BIND") == "any") return [IPAddress.Any, IPAddress.IPv6Any];
        return OwnAddresses();
    }

    static List<IPAddress> OwnAddresses()
    {
        var list = new List<IPAddress> { IPAddress.Loopback };
        if (Socket.OSSupportsIPv6) list.Add(IPAddress.IPv6Loopback);
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            foreach (var a in nic.GetIPProperties().UnicastAddresses.Select(x => x.Address))
                if (a.AddressFamily == AddressFamily.InterNetwork ? !IPAddress.IsLoopback(a)
                    : !a.IsIPv6LinkLocal && !a.IsIPv6Multicast && !IPAddress.IsLoopback(a))   // link-local needs a scope: left out
                    if (!list.Contains(a)) list.Add(a);
        }
        return list;
    }

    // ---------------- answered here: local records, and no going around the filter ----------------

    /// <summary>
    /// Names that turn off what would take devices around this filter, answered "no such name" whatever the lists say
    /// (paused too): Firefox's canary (it then leaves DNS over HTTPS off) and iCloud Private Relay's (Apple devices
    /// then ask here).
    /// </summary>
    static readonly HashSet<string> Canaries = ["use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"];
    public const string CanaryList = "Bypass protection";

    LocalAnswer? Local(byte[] query, string name, ushort type, int end) =>
        Canaries.Contains(name) ? new LocalAnswer(DnsPacket.Error(query, end, DnsPacket.NxDomain), CanaryList)
        // Discovery of this resolver's encrypted twin (RFC 9462, Windows 11 asks): asked upstream, the upstream would
        // name its own DoH server, and devices would go to it directly. This filter has none: no records.
        : name == "resolver.arpa" || name.EndsWith(".resolver.arpa", StringComparison.Ordinal)
            ? new LocalAnswer(DnsPacket.WithAddresses(query, end, type, [], 60), CanaryList)
        : records.TryGetValue(name, out var r)
            ? r.Target is { } target ? new LocalAnswer(null, null, target) : new LocalAnswer(DnsPacket.WithAddresses(query, end, type, r.Addresses, 60), null)
        : null;

    /// <summary>A local record: the name's addresses, or the name it is an alias of (a CNAME).</summary>
    public sealed record Record(IPAddress[] Addresses, string? Target);

    /// <summary>
    /// Local records, hosts-file style: an address, then one or more names; or a name, then its aliases (they answer
    /// with a CNAME to it and its addresses). # starts a comment. Each line that doesn't read is named in the error,
    /// and nothing changes.
    /// </summary>
    public static (Dictionary<string, Record> Records, string? Error) ParseRecords(string text)
    {
        var addresses = new Dictionary<string, List<IPAddress>>();
        var aliases = new Dictionary<string, string>();
        var lines = text.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            var words = lines[i].Split('#')[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (words.Length == 0) continue;
            bool isAddress = IPAddress.TryParse(words[0], out var address);
            if (words.Length < 2 || (isAddress && address!.AddressFamily == AddressFamily.InterNetwork && address.ToString() != words[0]))
                return ([], $"Line {i + 1}: an address, then the names it answers for, like \"192.168.1.10 nas.home\"; or a name, then its aliases.");
            var names = new List<string>();   // without the address; with the target first when there is none
            foreach (var w in isAddress ? words.Skip(1) : words)
            {
                string name = w.TrimEnd('.').ToLowerInvariant();
                if (name.Length is 0 or > 253 || name.Split('.').Any(l => l.Length is 0 or > 63 || !l.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
                    return ([], !isAddress && names.Count == 0 && w.Contains(':') ? $"Line {i + 1}: \"{w}\" isn't an address." : $"Line {i + 1}: \"{w}\" isn't a name.");
                names.Add(name);
            }
            foreach (var name in isAddress ? names : names.Skip(1))
                if (isAddress) (addresses.TryGetValue(name, out var list) ? list : addresses[name] = []).Add(address!);
                else if (aliases.TryGetValue(name, out var had) && had != names[0])
                    return ([], $"Line {i + 1}: {name} is an alias of {had} already.");
                else aliases[name] = names[0];
        }
        foreach (var (alias, target) in aliases)
        {
            if (addresses.ContainsKey(alias)) return ([], $"{alias} has addresses and is an alias too: give it one or the other.");
            if (aliases.ContainsKey(target)) return ([], $"{alias} is an alias of {target}, itself an alias: point it at the name with the addresses.");
        }
        var found = addresses.ToDictionary(a => a.Key, a => new Record([.. a.Value.Distinct()], null));
        foreach (var (alias, target) in aliases) found[alias] = new Record([], target);
        return (found, null);
    }

    /// <summary>The local records replaced; null when they read, else the line that doesn't (nothing changes then).</summary>
    public string? SetRecords(string text)
    {
        var (parsed, error) = ParseRecords(text);
        if (error is not null) return error;
        records = parsed;
        store.Change(c => c.LocalRecords = text);
        return null;
    }

    public int RecordCount => records.Count;

    // ---------------- pause ----------------

    public DateTime? PausedUntil => store.Read(c => c.PausedUntil);

    /// <summary>Blocking off until then (DateTime.MaxValue: until resumed); the bypass protection and local records stay.</summary>
    public void Pause(DateTime until)
    {
        if (until <= DateTime.Now) { Resume(); return; }
        store.Change(c => c.PausedUntil = until);
        server.Rules = new Rules();
        server.Cache?.Clear();   // names blocked meanwhile come back at once
        resume?.Dispose();
        if (until != DateTime.MaxValue)
            resume = new Timer(_ => Resume(), null, (long)Math.Min((until - DateTime.Now).TotalMilliseconds, uint.MaxValue - 1), Timeout.Infinite);
        Console.WriteLine(until == DateTime.MaxValue ? "Blocking paused." : $"Blocking paused until {until:t}.");
    }

    public void Resume()
    {
        resume?.Dispose();
        resume = null;
        bool was = store.Read(c => c.PausedUntil) is not null;
        store.Change(c => c.PausedUntil = null);
        server.Rules = built;
        if (was) Console.WriteLine("Blocking on again.");
    }

    // ---------------- devices ----------------

    /// <summary>The device's name from this server's resolver (a PTR lookup), in the background; none is fine.</summary>
    async Task LookUp(IPAddress address)
    {
        if (address.Equals(IPAddress.None)) return;
        if (IPAddress.IsLoopback(address)) { if (devices.TryGetValue(address, out var self)) self.Host = "this server"; return; }
        try
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var entry = await Dns.GetHostEntryAsync(address.ToString(), limit.Token);
            if (entry.HostName != address.ToString() && devices.TryGetValue(address, out var d)) d.Host = entry.HostName.TrimEnd('.');
        }
        catch (Exception x) when (x is SocketException or OperationCanceledException or ArgumentException) { }
    }

    /// <summary>The name to show for a device: the one given here, else its name on the network, else none.</summary>
    public string? NameOf(string? address) =>
        address is null ? null
        : store.Read(c => c.DeviceNames.GetValueOrDefault(address)) is { } given ? given
        : IPAddress.TryParse(address, out var a) && devices.TryGetValue(a, out var d) ? d.Host : null;

    public void Name(string address, string? name) => store.Change(c =>
    {
        if (string.IsNullOrWhiteSpace(name)) c.DeviceNames.Remove(address); else c.DeviceNames[address] = name.Trim();
    });

    // ---------------- the query log ----------------

    public void SetLogDays(int days)
    {
        store.Change(c => c.LogDays = days);
        QueryLog.Days = days;
        QueryLog.Prune();
    }

    public void ClearLog()
    {
        server.ClearLog();
        queryLog.Clear();
    }

    // ---------------- backup ----------------

    /// <summary>
    /// The settings from a backup put in place of these: lists, custom rules, local records, upstream servers, device
    /// names, the networks allowed besides the home's, the log's days. Never the password or the keys: those stay this
    /// server's. Null when done, else what is wrong with the backup (nothing changes then).
    /// </summary>
    public async Task<string?> Restore(Config b)
    {
        if (b.Lists is not { Count: <= 200 } || b.Lists.Any(l => l is null || string.IsNullOrWhiteSpace(l.Name) || l.Name.Length > 200 || l.Name.Any(char.IsControl)
                || !(Uri.TryCreate(l.Source, UriKind.Absolute, out var u) && u.Scheme is "https" or "http")))
            return "The backup's filter lists don't read: up to 200, each with a name and an http(s) address.";
        if (b.CustomRules is not { Length: <= 1_000_000 }) return "The backup's custom rules are missing or over 1 MB.";
        if (b.LocalRecords is not { Length: <= 100_000 }) return "The backup's local records are missing or over 100 KB.";
        var (parsed, error) = ParseRecords(b.LocalRecords);
        if (error is not null) return "The backup's local records: " + error;
        if (b.DeviceNames is not { Count: <= 1000 } || b.DeviceNames.Any(d => !IPAddress.TryParse(d.Key, out var a) || a.ToString() != d.Key || d.Value is not { Length: > 0 and <= 60 } || d.Value.Any(char.IsControl)))
            return "The backup's device names don't read: an address and a name of up to 60 characters each.";
        if (b.AllowedNetworks is not { Count: <= 50 } || b.AllowedNetworks.Any(n => !IPNetwork.TryParse(n, out _)))
            return "The backup's allowed networks don't read: each like 203.0.113.0/24.";
        if (!Config.LogDayChoices.Contains(b.LogDays)) return "The backup's query log days aren't 0, 1, 7, 30 or 90.";
        if (b.Upstreams is not { Count: > 0 and <= 8 }) return "The backup has no upstream DNS servers.";
        if (SetUpstreams(b.Upstreams) is { } bad) return "The backup's upstream servers: " + bad;   // checked last: it is the first change

        var had = store.Read(c => c.Lists.ToDictionary(l => l.Source, l => l.Updated));
        store.Change(c =>
        {
            // Kept copies of the same lists are used at once; the others are downloaded below.
            c.Lists = b.Lists.Select(l => new FilterList { Name = l.Name.Trim(), Source = l.Source, Enabled = l.Enabled, Updated = had.GetValueOrDefault(l.Source) }).ToList();
            c.CustomRules = b.CustomRules;
            c.LocalRecords = b.LocalRecords;
            c.DeviceNames = new(b.DeviceNames);
            c.AllowedNetworks = [.. b.AllowedNetworks];
        });
        records = parsed;
        SetLogDays(b.LogDays);
        await Rebuild();
        _ = Refresh(onlyOld: true);
        return null;
    }

    // ---------------- lists and rules ----------------

    /// <summary>The rules built again from the lists' copies and the custom rules, away from the requests; swapped in when ready.</summary>
    public async Task Rebuild()
    {
        int mine = Interlocked.Increment(ref rebuilds);
        var (lists, custom) = store.Read(c => (c.Lists.Where(l => l.Enabled).ToList(), c.CustomRules));
        var (rules, counts) = await Task.Run(() =>
        {
            var r = new Rules();
            var c = lists.Select(l => FilterLists.Cached(l.Source) is { } text ? r.Add(text, l.Name) : ((int, int)?)null).ToList();
            r.Add(custom, "Custom rules");
            return (r, c);
        });
        if (mine != rebuilds) return;   // a newer one started meanwhile
        built = rules;
        if (PausedUntil is null) server.Rules = rules;
        // The old rules and the lists' text (hundreds of MB at the peak) are garbage now: given back to the system at
        // once, not kept for later, so a Raspberry Pi stays clear. A pause of a fraction of a second, once a rebuild.
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        store.Change(_ =>
        {
            for (int i = 0; i < lists.Count; i++)
                if (counts[i] is { } n) { lists[i].Rules = n.Item1; lists[i].New = n.Item2; }
        });
    }

    /// <summary>
    /// Downloads the lists (all of them, or those a day old or never fetched), four at a time, then builds the rules.
    /// False when another download already runs: one at a time.
    /// </summary>
    public async Task<bool> Refresh(bool onlyOld)
    {
        if (!await fetching.WaitAsync(0)) return false;
        try
        {
            var due = store.Read(c => c.Lists.Where(l => l.Enabled && (!onlyOld || l.Updated is null || DateTime.Now - l.Updated > TimeSpan.FromDays(1))).ToList());
            if (due.Count == 0) return true;
            var got = await FetchAll(due.Select(l => l.Source).Distinct().ToList());
            store.Change(_ =>
            {
                foreach (var l in due)
                    if (got[l.Source] is { } error) l.Error = error;
                    else { l.Updated = DateTime.Now; l.Error = null; }
            });
            await Rebuild();
            return true;
        }
        finally { fetching.Release(); }
    }

    /// <summary>
    /// Lists added by address (http or https only: nothing a request says is opened as a path on this server), each
    /// named from its own title. Returns what was added and why the others weren't, or null when a download runs already.
    /// </summary>
    public async Task<(List<string> Added, List<string> Problems)?> Add(IEnumerable<string> sources)
    {
        if (!await fetching.WaitAsync(0)) return null;
        try
        {
            var problems = new List<string>();
            var fresh = new List<string>();
            var have = store.Read(c => c.Lists.Select(l => l.Source).ToHashSet(StringComparer.OrdinalIgnoreCase));
            foreach (string s in sources.Select(s => s.Trim()).Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!(Uri.TryCreate(s, UriKind.Absolute, out var uri) && uri.Scheme is "https" or "http")) problems.Add($"Not an http(s) address: {s}");
                else if (have.Contains(s)) problems.Add($"Already here: {s}");
                else fresh.Add(s);
            }
            var got = await FetchAll(fresh);
            var added = new List<string>();
            store.Change(c =>
            {
                foreach (string s in fresh)
                {
                    if (got[s] is { } error) { problems.Add($"Couldn't get {s}: {error}"); continue; }
                    string title = FilterLists.NameFor(s, FilterLists.Cached(s) ?? ""), name = title;
                    for (int i = 2; c.Lists.Any(l => l.Name == name); i++) name = $"{title} ({i})";   // names count the blocks: one each
                    c.Lists.Add(new FilterList { Name = name, Source = s, Updated = DateTime.Now });
                    added.Add(name);
                }
            });
            if (added.Count > 0) await Rebuild();
            return (added, problems);
        }
        finally { fetching.Release(); }
    }

    /// <summary>Each source's error, or null when it came; four at a time, each download off the request's thread.</summary>
    static async Task<Dictionary<string, string?>> FetchAll(List<string> sources)
    {
        using var gate = new SemaphoreSlim(4);
        var results = await Task.WhenAll(sources.Select(async s =>
        {
            await gate.WaitAsync();
            try { await Task.Run(() => FilterLists.Fetch(s)); return (s, (string?)null); }
            catch (Exception x) when (x is HttpRequestException or IOException or InvalidDataException or TaskCanceledException or UnauthorizedAccessException or ArgumentException)
            { return (s, x.Message); }
            finally { gate.Release(); }
        }));
        return results.ToDictionary(r => r.s, r => r.Item2);
    }

    /// <summary>
    /// The upstream servers replaced, in the order given; the kept answers forgotten. Null when they are good, else
    /// what is wrong: one that doesn't read, or that is this filter itself (each of its queries would ask itself again).
    /// </summary>
    public string? SetUpstreams(IReadOnlyList<string> texts)
    {
        var list = new List<Upstream>();
        var own = OwnAddresses();
        foreach (var t in texts.Select(t => t.Trim()).Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try { list.Add(Upstream.Parse(t)); }
            catch (FormatException x) { return x.Message; }
            if (list[^1].EndPoint is { } ep && ep.Port == Port && (IPAddress.IsLoopback(ep.Address) || own.Contains(ep.Address)))
                return $"{t} is this server: it would ask itself. Give another DNS server (another port on this machine is fine, like Unbound's 127.0.0.1:5335).";
        }
        if (list.Count is 0 or > 8) return "Give from 1 to 8 DNS servers.";
        server.Upstreams = [.. list];
        server.Cache?.Clear();
        store.Change(c => c.Upstreams = list.Select(u => u.Text).ToList());
        return null;
    }
}
