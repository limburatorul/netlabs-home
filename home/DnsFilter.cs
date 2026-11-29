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
    volatile Policies policies = Policies.Of(store.Config);
    Timer? resume;

    public DnsStats Stats { get; } = DnsStats.Load();
    /// <summary>The dashboard's other numbers: per device, per upstream, and what the policies did.</summary>
    public HomeStats Extra { get; } = HomeStats.Load();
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
            Extra.Record(e);
        };
        QueryLog.Days = store.Read(c => c.LogDays);
        _ = queryLog.Run(stop);
        SetRecords(store.Read(c => c.LocalRecords));
        Services.SetOwn(store.Read(c => c.CustomServices.ToList()));
        if (SetForwards(store.Read(c => c.Forwards)) is { } unread) Console.WriteLine("Names asked of another server: " + unread);
        if (store.Read(c => c.PausedUntil) is { } until) Pause(until);
        await Rebuild();   // from the copies already downloaded; the refresh below brings what's new
        Listen();
        _ = Refresh(onlyOld: true);
        _ = LoadCategories();
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        for (int tick = 1; await Wait(timer, stop); tick++)
        {
            Listen();                                           // the server's addresses changed (DHCP, a new interface)
            ReadNeighbours();                                   // and its neighbours: a device's address is another's a day later
            if (tick % 5 == 0) { Stats.Save(); Extra.Save(); }
            if (tick % 60 == 0) { _ = Refresh(onlyOld: true); _ = LoadCategories(); }   // hourly: the lists a day old, as Net Labs does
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
        Extra.Save();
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

    LocalAnswer? Local(byte[] query, string name, ushort type, int end, IPAddress? client) =>
        Canaries.Contains(name) ? new LocalAnswer(DnsPacket.Error(query, end, DnsPacket.NxDomain), CanaryList)
        // Discovery of this resolver's encrypted twin (RFC 9462, Windows 11 asks): asked upstream, the upstream would
        // name its own DoH server, and devices would go to it directly. This filter has none: no records.
        : name == "resolver.arpa" || name.EndsWith(".resolver.arpa", StringComparison.Ordinal)
            ? new LocalAnswer(DnsPacket.WithAddresses(query, end, type, [], 60), CanaryList)
        : RecordOf(name) is { } r
            ? r.Target is { } target ? new LocalAnswer(null, null, target) : new LocalAnswer(DnsPacket.WithAddresses(query, end, type, r.Addresses, 60), null)
        : ByPolicy(AwayProfile.Value is { } away ? policies.Profile(away) : policies.For(MacOf(client), client?.ToString()), query, name, type, end);

    /// <summary>The profile of a device that asks over encrypted DNS with its token (EncryptedDns sets it for the query): it keeps it wherever it is.</summary>
    public static readonly AsyncLocal<string?> AwayProfile = new();

    /// <summary>
    /// The device's policy (its profile's, else the home's), after the local records and before the lists: its hours
    /// without internet and blocked services block, safe search answers the search engines' names as aliases of their
    /// safe hosts, and a device the lists don't apply to has the rest asked upstream.
    /// </summary>
    LocalAnswer? ByPolicy(Policy p, byte[] query, string name, ushort type, int end) =>
        (p.Blocker(name, DateTime.Now) ?? Category(p, name)) is { } by ? new LocalAnswer(DnsPacket.Blocked(query, end, type), by)
        : p.SafeSearch && SafeSearch.Target(name) is { } safe ? new LocalAnswer(null, null, safe, Note: "safe search")
        : p.Lists ? null : new LocalAnswer(null, null, Unfiltered: true, Note: "its profile has the lists off");

    /// <summary>What this filter would do with a name, asked by a device (none: one that follows the home's settings), and why.</summary>
    public (bool Blocked, string Why) Check(string name, IPAddress? client)
    {
        if (Canaries.Contains(name) || name == "resolver.arpa" || name.EndsWith(".resolver.arpa", StringComparison.Ordinal)) return (true, $"Answered \"no such name\": {CanaryList.ToLowerInvariant()}, so devices don't go around the filter.");
        if (RecordOf(name) is { } r) return (false, r.Target is { } t ? $"Answered here: a local record, an alias of {t}." : $"Answered here: a local record, {string.Join(", ", r.Addresses.Select(a => a.ToString()))}.");
        var p = policies.For(MacOf(client), client?.ToString());
        if (p.Blocker(name, DateTime.Now) is { } by) return (true, by.StartsWith("Blocked", StringComparison.Ordinal) ? by + "." : $"Blocked: {by.ToLowerInvariant()}.");
        if (Category(p, name) is { } kind) return (true, $"Blocked: {kind.ToLowerInvariant()}. An allow rule of your own (@@||{name}^) opens it.");
        if (p.SafeSearch && SafeSearch.Target(name) is { } safe) return (false, $"Allowed, with safe search: answered as {safe}.");
        if (!p.Lists) return (false, "Allowed: this device's profile has the filter lists off.");
        string? list = built.Blocker(name);
        if (list is not null && PausedUntil is not null) return (false, $"Allowed while blocking is paused; \"{list}\" blocks it otherwise.");
        if (list is not null) return (true, $"Blocked by \"{list}\".");
        return (false, server.Route?.Invoke(name) is { } to ? $"Allowed: asked of {to.Text}." : "Allowed: no list or rule blocks it.");
    }

    // ---------------- categories: a list for each kind of site, for the policies that block it ----------------

    volatile Dictionary<string, Rules> categoryRules = [];
    readonly Dictionary<string, DateTime> categoryFetched = [];
    readonly SemaphoreSlim categoryGate = new(1, 1);

    /// <summary>
    /// The category that blocks a name for this policy ("Category: Adult sites"), unless the lifting is on or one of
    /// your own allow rules names it: @@||name^ in the custom rules opens a site a category has wrong.
    /// </summary>
    string? Category(Policy p, string name)
    {
        if (p.Categories.Count == 0 || p.LiftedUntil > DateTime.Now) return null;
        var all = categoryRules;
        foreach (string id in p.Categories)
            if (all.TryGetValue(id, out var rules) && rules.Blocker(name) is not null && !built.Allows(name))
                return "Category: " + Categories.All.First(c => c.Id == id).Name;
        return null;
    }

    /// <summary>
    /// The lists of the categories some policy blocks: from their kept copies at once, downloaded when there is none
    /// or it is a day old. One at a time; a list that can't be had now keeps its last copy.
    /// </summary>
    async Task LoadCategories()
    {
        await categoryGate.WaitAsync();
        try
        {
            var wanted = store.Read(c => c.Profiles.Select(p => p.Policy).Append(c.Home).SelectMany(p => p.Categories).Distinct().ToList());
            var next = new Dictionary<string, Rules>();
            foreach (var category in Categories.All.Where(c => wanted.Contains(c.Id)))
            {
                string? text = FilterLists.Cached(category.Source);
                if (text is null || !categoryFetched.TryGetValue(category.Id, out var when) || DateTime.Now - when > TimeSpan.FromDays(1))
                {
                    try { text = await FilterLists.Fetch(category.Source); categoryFetched[category.Id] = DateTime.Now; }
                    catch (Exception x) when (x is HttpRequestException or IOException or InvalidDataException or TaskCanceledException or UnauthorizedAccessException)
                    { Console.WriteLine($"Category {category.Name}: its list couldn't be downloaded ({x.Message})" + (text is null ? "; it blocks nothing until it can." : "; the copy kept is used.")); }
                }
                if (text is null) continue;
                string content = text;
                next[category.Id] = await Task.Run(() => { var r = new Rules(); r.Add(content, category.Name); return r; });
            }
            categoryRules = next;
            server.Cache?.Clear();
        }
        finally { categoryGate.Release(); }
    }

    // ---------------- which device is asking ----------------

    /// <summary>The MAC address of the device this server's DHCP gave an address, when that is on (Program sets it).</summary>
    public Func<string, string?>? DhcpMac;
    volatile Dictionary<string, string> neighbours = [];
    long neighboursRead = -10_000;

    /// <summary>
    /// A device's MAC address, so its profile stays with it when its address changes: from this server's DHCP, else
    /// from the system's table of neighbours (Linux; the devices on this server's own network). None for IPv6, for a
    /// device behind another router, and in a Docker bridge: such a device is known by its address.
    /// ponytail: IPv6 neighbours aren't read (no file for them); a device asking over IPv6 gets the home's policy
    /// </summary>
    public string? MacOf(IPAddress? address)
    {
        if (address is null || address.AddressFamily != AddressFamily.InterNetwork) return null;
        string text = address.ToString();
        if (DhcpMac?.Invoke(text) is { } leased) return leased;
        if (!neighbours.ContainsKey(text) && Environment.TickCount64 - Interlocked.Read(ref neighboursRead) > 5000) ReadNeighbours();
        return neighbours.GetValueOrDefault(text);
    }

    void ReadNeighbours()
    {
        Interlocked.Exchange(ref neighboursRead, Environment.TickCount64);
        const string Table = "/proc/net/arp";
        if (!File.Exists(Table)) return;
        try
        {
            // "IP address  HW type  Flags  HW address  Mask  Device"; flags 0x0 is an entry not answered yet
            neighbours = File.ReadLines(Table).Skip(1).Select(l => l.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                .Where(w => w.Length >= 4 && w[2] != "0x0" && w[3] != "00:00:00:00:00:00")
                .GroupBy(w => w[0]).ToDictionary(g => g.Key, g => g.First()[3].ToLowerInvariant());
        }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { }
    }

    // ---------------- the home's policy, the profiles, the home's own services ----------------

    void Reload()
    {
        Services.SetOwn(store.Read(c => c.CustomServices.ToList()));
        policies = store.Read(Policies.Of);
        server.Cache?.Clear();   // so a change shows at once
        _ = LoadCategories();
    }

    /// <summary>The profile a device is in, by its MAC address or its address; null: the home's.</summary>
    public string? ProfileOf(IPAddress address)
    {
        string? mac = MacOf(address);
        return store.Read(c => (mac is not null ? c.Devices.GetValueOrDefault(mac) : null) ?? c.Devices.GetValueOrDefault(address.ToString()));
    }

    /// <summary>The home's policy (no profile) or a profile's replaced. Null when done, else what is wrong.</summary>
    public string? SetPolicy(string? profile, Policy policy)
    {
        if (policy.Problem() is { } problem) return problem;
        bool found = true;
        store.Change(c =>
        {
            if (profile is null) { policy.Lists = true; policy.LiftedUntil = c.Home.LiftedUntil; c.Home = policy; }   // the home's lists are turned off by the pause, not here
            else if (c.Profiles.FirstOrDefault(p => p.Id == profile) is { } p) { policy.LiftedUntil = p.Policy.LiftedUntil; p.Policy = policy; }
            else found = false;
        });
        if (!found) return "No such profile.";
        Reload();
        return null;
    }

    /// <summary>The blocked services and hours without internet of the home or of a profile lifted until then; null puts them back.</summary>
    public bool Lift(string? profile, DateTime? until)
    {
        bool found = true;
        store.Change(c =>
        {
            // A copy, swapped in: the DNS path reads the policy it has without a lock.
            static Policy With(Policy p, DateTime? until) => new() { Lists = p.Lists, SafeSearch = p.SafeSearch, Services = p.Services, ServiceHours = p.ServiceHours, Offline = p.Offline, LiftedUntil = until };
            if (profile is null) c.Home = With(c.Home, until);
            else if (c.Profiles.FirstOrDefault(p => p.Id == profile) is { } p) p.Policy = With(p.Policy, until);
            else found = false;
        });
        if (found) Reload();
        return found;
    }

    /// <summary>A new profile, with nothing blocked yet; its id, or null when there are 50 already.</summary>
    public string? AddProfile(string name)
    {
        string? id = null;
        store.Change(c =>
        {
            if (c.Profiles.Count >= 50) return;
            id = Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(4));
            c.Profiles.Add(new Profile { Id = id, Name = name });
        });
        if (id is not null) Reload();
        return id;
    }

    public bool RenameProfile(string id, string name)
    {
        bool found = false;
        store.Change(c => { if (c.Profiles.FirstOrDefault(p => p.Id == id) is { } p) { p.Name = name; found = true; } });
        return found;
    }

    /// <summary>A profile taken away: its devices, at home and away, follow the home's again.</summary>
    public bool RemoveProfile(string id)
    {
        bool found = false;
        store.Change(c =>
        {
            found = c.Profiles.RemoveAll(p => p.Id == id) > 0;
            foreach (var key in c.Devices.Where(d => d.Value == id).Select(d => d.Key).ToList()) c.Devices.Remove(key);
            foreach (var d in c.Encrypted.Away.Where(d => d.Profile == id)) d.Profile = null;
        });
        if (found) Reload();
        return found;
    }

    /// <summary>
    /// A device put in a profile, or back with the home (no profile): by its MAC address when this server knows it,
    /// else by its address. Given an address, or the key it is kept under already. False when there is no such profile.
    /// </summary>
    public bool Assign(string device, string? profile)
    {
        string key = IPAddress.TryParse(device, out var a) && MacOf(a) is { } mac ? mac : device;
        bool found = true;
        store.Change(c =>
        {
            if (profile is not null && c.Profiles.All(p => p.Id != profile)) { found = false; return; }
            c.Devices.Remove(key); c.Devices.Remove(device);
            if (profile is not null && c.Devices.Count < 1000) c.Devices[key] = profile;
        });
        if (found) Reload();
        return found;
    }

    /// <summary>A service of the home's own added; null when done, else what is wrong.</summary>
    public string? AddService(string name, string domains)
    {
        if (Services.Domains(domains) is not { } list) return "Give the service's domains, like example.com: names with a dot, up to 200.";
        if (store.Read(c => c.CustomServices.Count) >= 200) return "Up to 200 services of your own.";
        store.Change(c => c.CustomServices.Add(new CustomService { Id = "own-" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(4)), Name = name, Domains = list }));
        Reload();
        return null;
    }

    /// <summary>A service of the home's own taken away, from the policies that block it too.</summary>
    public bool RemoveService(string id)
    {
        bool found = false;
        store.Change(c =>
        {
            found = c.CustomServices.RemoveAll(s => s.Id == id) > 0;
            foreach (var p in c.Profiles.Select(p => p.Policy).Append(c.Home)) p.Services = [.. p.Services.Where(s => s != id)];   // a new list: the DNS path may be reading the old
        });
        if (found) Reload();
        return found;
    }

    // ---------------- names asked of another server ----------------

    /// <summary>
    /// "lan 192.168.1.1" per line: every name under the domain is asked of that server, not of the upstreams (the
    /// router knows the home's own names; "168.192.in-addr.arpa 192.168.1.1" asks it for the devices' names too).
    /// The routes, or the line that doesn't read.
    /// </summary>
    (Dictionary<string, Upstream> Routes, string? Error) ParseForwards(string text)
    {
        var routes = new Dictionary<string, Upstream>();
        var own = OwnAddresses();
        var lines = text.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            var words = lines[i].Split('#')[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (words.Length == 0) continue;
            string domain = words[0].Trim('.').ToLowerInvariant();
            if (words.Length != 2 || domain.Length is 0 or > 253 || domain.Split('.').Any(l => l.Length is 0 or > 63 || !l.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
                return ([], $"Line {i + 1}: a domain, then the server to ask for it, like \"lan 192.168.1.1\".");
            try { routes[domain] = Upstream.Parse(words[1]); }
            catch (FormatException x) { return ([], $"Line {i + 1}: {x.Message}"); }
            if (routes[domain].EndPoint is { } ep && ep.Port == Port && (IPAddress.IsLoopback(ep.Address) || own.Contains(ep.Address)))
                return ([], $"Line {i + 1}: {words[1]} is this server: it would ask itself.");
        }
        return routes.Count <= 100 ? (routes, null) : ([], "Up to 100 domains.");
    }

    /// <summary>The names asked of another server replaced; null when they read, else the line that doesn't (nothing changes then).</summary>
    public string? SetForwards(string text)
    {
        var (routes, error) = ParseForwards(text);
        if (error is not null) return error;
        server.Route = routes.Count == 0 ? null : name =>
        {
            for (string s = name; ; )
            {
                if (routes.TryGetValue(s, out var to)) return to;
                int dot = s.IndexOf('.');
                if (dot < 0) return null;
                s = s[(dot + 1)..];
            }
        };
        server.Cache?.Clear();
        store.Change(c => c.Forwards = text);
        return null;
    }

    /// <summary>The local record for a name: its own, else the one for every name under a domain above it (*.home.lab).</summary>
    Record? RecordOf(string name)
    {
        var all = records;
        if (all.TryGetValue(name, out var exact)) return exact;
        for (int dot = name.IndexOf('.'); dot >= 0; dot = name.IndexOf('.', dot + 1))
            if (all.TryGetValue("*" + name[dot..], out var under)) return under;
        return null;
    }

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
                // "*.home.lab": every name under home.lab (not home.lab itself); the star only as the first label, and only for addresses
                string plain = isAddress && name.StartsWith("*.", StringComparison.Ordinal) ? name[2..] : name;
                if (plain.Length is 0 or > 251 || plain.Split('.').Any(l => l.Length is 0 or > 63 || !l.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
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

    /// <summary>The name a device gave this server's DHCP, when that is on (Program sets it).</summary>
    public Func<string, string?>? DhcpName;

    /// <summary>The name to show for a device: the one given here, else its name on the network, else the one it gave DHCP, else none.</summary>
    public string? NameOf(string? address) =>
        address is null ? null
        : store.Read(c => c.DeviceNames.GetValueOrDefault(address)) is { } given ? given
        : IPAddress.TryParse(address, out var a) && devices.TryGetValue(a, out var d) && d.Host is { } host ? host
        : DhcpName?.Invoke(address);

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
        if (b.Home is null || b.Profiles is not { Count: <= 50 } || b.Devices is not { Count: <= 1000 } || b.CustomServices is not { Count: <= 200 } || b.Forwards is not { Length: <= 10_000 }
                || b.CustomServices.Any(s => s is not { Id.Length: > 4 and <= 20, Name.Length: > 0 and <= 60, Domains: not null } || !s.Id.StartsWith("own-", StringComparison.Ordinal) || Services.Domains(string.Join(' ', s.Domains)) is null)
                || b.Profiles.Any(p => p is not { Id.Length: > 0 and <= 20, Name.Length: > 0 and <= 60, Policy: not null }) || b.Profiles.Select(p => p.Id).Distinct().Count() != b.Profiles.Count
                || b.Devices.Any(d => d.Key.Length is 0 or > 45 || b.Profiles.All(p => p.Id != d.Value)))
            return "The backup's profiles and services don't read.";
        var known = Services.BuiltIn.Select(s => s.Id).Concat(b.CustomServices.Select(s => s.Id)).ToHashSet();
        if (b.Profiles.Select(p => p.Policy).Append(b.Home).Any(p => p.Problem(known.Contains) is not null)) return "The backup's blocked services and hours don't read.";
        if (ParseForwards(b.Forwards).Error is { } route) return "The backup's names asked of another server: " + route;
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
            b.Home.Lists = true;
            c.Home = b.Home;
            c.Profiles = [.. b.Profiles];
            c.Devices = new(b.Devices);
            c.CustomServices = [.. b.CustomServices];
            foreach (var d in c.Encrypted.Away.Where(d => c.Profiles.All(p => p.Id != d.Profile))) d.Profile = null;
        });
        records = parsed;
        Reload();
        SetForwards(b.Forwards);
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
