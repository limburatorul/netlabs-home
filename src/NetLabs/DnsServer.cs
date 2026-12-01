using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace NetLabs;

/// <param name="Client">The device that asked (Net Labs Home); null in Net Labs, where it is always this PC.</param>
/// <param name="Cached">Answered from Net Labs Home's cache, without asking upstream.</param>
/// <param name="Local">Answered by Net Labs Home itself, from its local records.</param>
/// <param name="Upstream">The upstream server whose answer this is (Net Labs Home's dashboard counts them); null when none was asked.</param>
/// <param name="Note">Why Net Labs Home answered an allowed name its own way ("safe search"), for its log.</param>
public sealed record QueryEntry(DateTime Time, string Name, string Type, string? BlockedBy, double Ms, bool NoAnswer, IPAddress? Client = null, bool Cached = false, bool Local = false, string? Note = null, string? Upstream = null)
{
    public bool IsBlocked => BlockedBy is not null;
    public string Status => BlockedBy is not null ? $"Blocked · {BlockedBy}" : NoAnswer ? "No answer from upstream"
        : Local ? "Allowed · local record" : Cached ? "Allowed · from the cache" : Note is not null ? $"Allowed · {Note}" : "Allowed";
    public string MsText => $"{Ms:0} ms";
    public override string ToString() => Name;   // what a screen reader says for the row
}

/// <summary>
/// An answer given by the server itself; BlockedBy null means it counts as allowed. With a Target, the name is that
/// one's alias (a CNAME): the answer is built from the target's, and Answer isn't used. Unfiltered: no answer given
/// here, and the rules don't decide either: the name is asked upstream (a device Net Labs Home doesn't filter).
/// </summary>
public readonly record struct LocalAnswer(byte[]? Answer, string? BlockedBy, string? Target = null, bool Unfiltered = false, string? Note = null);

/// <summary>
/// A DNS server, like AdGuard Home's: names the rules block get 0.0.0.0, the rest go to the upstream server as they
/// are. UDP and TCP (Windows retries over TCP when an answer doesn't fit in UDP). Net Labs runs it on 127.0.0.1:53 and
/// [::1]:53 for this PC; Net Labs Home on the server's addresses, for the home network.
/// </summary>
public sealed class DnsServer : IDisposable
{
    public volatile Rules Rules = new();
    /// <summary>Asked in order; one that failed lately goes after the others (Net Labs Home's list). Net Labs has one.</summary>
    public volatile Upstream[] Upstreams;
    /// <summary>Net Labs' one plain upstream; setting it replaces the list.</summary>
    public IPAddress Upstream { get => Upstreams[0].Address ?? IPAddress.None; set => Upstreams = [new(value)]; }
    /// <summary>Answers kept (Net Labs Home); none in Net Labs, where Windows keeps them.</summary>
    public DnsCache? Cache;
    public long Total, Blocked;
    /// <summary>Where the dashboard's numbers are kept; none in the checks.</summary>
    public DnsStats? Stats;
    /// <summary>Who may ask: null lets anyone that reaches the sockets (Net Labs, on loopback only). Others get no answer.</summary>
    public Func<IPAddress, bool>? Allow;
    /// <summary>
    /// When the upstream doesn't answer: false gives no answer, so Windows asks its second server (Net Labs puts the
    /// upstream there); true gives SERVFAIL, so a device whose only server this is stops waiting (Net Labs Home).
    /// </summary>
    public bool ServFailWhenNoAnswer;
    /// <summary>
    /// Names answered here before the rules (Net Labs Home's local records, and the names that keep devices from going
    /// around the filter): the answer, and the "blocked by" it counts as (null: allowed). Null: the rules decide.
    /// Given the query, its name in lower case, its type, where its question ends, and the device that asks.
    /// </summary>
    public volatile Func<byte[], string, ushort, int, IPAddress?, LocalAnswer?>? Local;
    /// <summary>The one server asked for a name, in place of the upstreams (Net Labs Home: the home's own names, asked of the router); null: the upstreams.</summary>
    public volatile Func<string, Upstream?>? Route;
    /// <summary>Asked only when no upstream answers (Net Labs Home): the home keeps its internet while its usual servers are away.</summary>
    public volatile Upstream[] Fallback = [];
    /// <summary>Every upstream asked at once, the first answer taken (Net Labs Home): faster, and each server sees every name.</summary>
    public volatile bool Race;
    /// <summary>How a blocked name is answered: 0 with 0.0.0.0 and ::, 1 with "no such name", 2 with "refused".</summary>
    public volatile int BlockMode;
    /// <summary>
    /// Net Labs Home's page for blocked names: given this server's address a blocked query came to (its socket's own;
    /// 0.0.0.0 or :: for a socket on every address), the address to answer it with, where a page says why; null: as
    /// <see cref="BlockMode"/> says. A query that came another way (<see cref="Resolve"/>) is answered as BlockMode says.
    /// </summary>
    public volatile Func<IPAddress, IPAddress?>? PageAddress;
    static readonly AsyncLocal<IPAddress?> arrivedAt = new();
    /// <summary>
    /// A look at an upstream's answer before it is given (Net Labs Home): the name asked, the answer, the device; what
    /// blocks it, or null. Its rebinding check and its policies' say on the names an answer is an alias of.
    /// </summary>
    public volatile Func<string, byte[], IPAddress?, string?>? Inspect;
    /// <summary>
    /// The upstream servers of the device that asks, when it has its own (Net Labs Home's profiles); null: everyone's.
    /// Such a device is asked for apart from the kept answers, which are what everyone's servers said.
    /// </summary>
    public volatile Func<IPAddress?, Upstream[]?>? UpstreamsFor;
    /// <summary>After every query answered (Net Labs Home's log on disk and counts per device). Called off the window's thread.</summary>
    public event Action<QueryEntry>? Answered;

    const int LogSize = 1000, MaxTcp = 100;
    static readonly TimeSpan TcpIdle = TimeSpan.FromSeconds(10);   // RFC 7766's advice for a server
    readonly ConcurrentQueue<QueryEntry> log = new();
    readonly List<IDisposable> sockets = [];
    readonly CancellationTokenSource stop = new();
    readonly SemaphoreSlim tcpSlots = new(MaxTcp);

    public DnsServer(IPAddress upstream) => Upstreams = [new(upstream)];
    public DnsServer(Upstream[] upstreams) => Upstreams = upstreams;

    /// <summary>Newest first.</summary>
    public QueryEntry[] Log() => log.Reverse().ToArray();

    /// <summary>
    /// Listens on each address given, UDP and TCP (127.0.0.1 and ::1 when none are). Throws SocketException when port 53
    /// is taken (another DNS server, Docker, Internet Connection Sharing) or can't be opened (no right to).
    /// </summary>
    public void Start(IEnumerable<IPAddress>? addresses = null, int port = 53)
    {
        foreach (var address in addresses ?? [IPAddress.Loopback, IPAddress.IPv6Loopback])
        {
            bool v6 = address.AddressFamily == AddressFamily.InterNetworkV6;
            var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            var tcp = new TcpListener(address, port);
            try
            {
                if (v6) socket.DualMode = false;   // [::] beside 0.0.0.0, each its own family
                if (OperatingSystem.IsWindows())
                {
                    // Without this, an answer sent to a client that already gave up makes the next receive throw (ICMP port unreachable).
                    const int SIO_UDP_CONNRESET = -1744830452;
                    socket.IOControl(SIO_UDP_CONNRESET, [0, 0, 0, 0], null);
                }
                socket.Bind(new IPEndPoint(address, port));
                if (v6) tcp.Server.DualMode = false;
                tcp.Start();
            }
            catch { socket.Dispose(); tcp.Server.Dispose(); throw; }   // neither half kept: the address can be tried again
            // Made for the socket's own family: a UdpClient keeps the family it was made with (IPv4 unless told), whatever
            // socket it is given, and then refuses to receive on an IPv6 one. Its own first socket is closed, ours put in.
            var udp = new UdpClient(address.AddressFamily);
            udp.Client.Dispose();
            udp.Client = socket;
            sockets.Add(udp);
            _ = ServeUdp(udp);
            sockets.Add(tcp.Server);
            _ = ServeTcp(tcp);
        }
    }

    /// <summary>Stops listening, to Start again on other addresses (Net Labs Home, when the server's addresses change).</summary>
    public void Close()
    {
        foreach (var s in sockets) s.Dispose();
        sockets.Clear();
    }

    async Task ServeUdp(UdpClient udp)
    {
        var at = ((IPEndPoint)udp.Client.LocalEndPoint!).Address;
        while (!stop.IsCancellationRequested)
        {
            UdpReceiveResult r;
            try { r = await udp.ReceiveAsync(stop.Token); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { continue; }
            if (Allow is { } allow && !allow(Unmapped(r.RemoteEndPoint.Address))) continue;
            _ = Task.Run(async () =>
            {
                arrivedAt.Value = at;
                byte[]? answer = await Answer(r.Buffer, tcp: false, Unmapped(r.RemoteEndPoint.Address));
                if (answer is not null) try { await udp.SendAsync(answer, r.RemoteEndPoint); } catch (Exception e) when (e is SocketException or ObjectDisposedException) { }
            });
        }
    }

    async Task ServeTcp(TcpListener listener)
    {
        var at = ((IPEndPoint)listener.LocalEndpoint).Address;
        while (!stop.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(stop.Token); }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException) { return; }
            catch (SocketException) { continue; }
            var from = client.Client.RemoteEndPoint is IPEndPoint ep ? Unmapped(ep.Address) : IPAddress.None;
            // Not one of ours, or too many connections open already: closed at once.
            if ((Allow is { } allow && !allow(from)) || !tcpSlots.Wait(0)) { client.Dispose(); continue; }
            _ = Task.Run(async () =>
            {
                arrivedAt.Value = at;
                using (client)
                try
                {
                    var s = client.GetStream();
                    s.WriteTimeout = 5000;
                    // One client may send several queries on one connection, each with a 2-byte length in front. A
                    // connection quiet for 10 seconds is closed, so idle ones can't hold all the slots.
                    while (true)
                    {
                        using var idle = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                        idle.CancelAfter(TcpIdle);
                        if (await ReadFramed(s, idle.Token) is not { } query) break;
                        if (await Answer(query, tcp: true, from) is { } answer) await WriteFramed(s, answer);
                    }
                }
                catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException or OperationCanceledException) { }
                finally { tcpSlots.Release(); }
            });
        }
    }

    static IPAddress Unmapped(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;

    /// <summary>A query that came another way (Net Labs Home's DNS over TLS and over HTTPS), answered as one over TCP.</summary>
    public Task<byte[]?> Resolve(byte[] query, IPAddress? client) => Answer(query, tcp: true, client);

    async Task<byte[]?> Answer(byte[] query, bool tcp, IPAddress? client)
    {
        // Answers are never answered; another opcode (NOTIFY, UPDATE) isn't ours; anything else that isn't one plain
        // question is malformed for this server. None of it goes upstream.
        if (query.Length < 12 || (query[2] & 0x80) != 0) return null;
        if ((query[2] & 0x78) != 0) return DnsPacket.Error(query, 12, DnsPacket.NotImp);
        if (!DnsPacket.TryReadQuestion(query, out string name, out ushort type, out int end))
            return DnsPacket.Error(query, 12, DnsPacket.FormErr);

        long started = Stopwatch.GetTimestamp();
        Interlocked.Increment(ref Total);
        name = name.ToLowerInvariant();
        var local = Local?.Invoke(query, name, type, end, client);
        bool unfiltered = local is { Unfiltered: true };
        string? note = local?.Note;
        if (unfiltered) local = null;
        string? by = local is { } l ? l.BlockedBy : unfiltered ? null : Rules.Blocker(name);
        byte[]? answer;
        bool cached = false;
        string? asked = null;
        int max = tcp ? ushort.MaxValue : DnsPacket.UdpSize(query, end);
        if (local is { } here)
        {
            answer = here.Target is { } target ? await Alias(query, end, type, target, tcp, client) : here.Answer;
            if (answer?.Length > max) answer = DnsPacket.Truncated(query, end);
            if (by is not null) Interlocked.Increment(ref Blocked);
        }
        else if (by is null)
        {
            var own = UpstreamsFor?.Invoke(client);
            bool stale = false;
            answer = own is null ? Cache?.Get(query, name, end, ushort.MaxValue, out stale) : null;
            cached = answer is not null;
            if (stale) _ = Renew(query, name, end, tcp);   // given as it is, asked again behind
            if (answer is null && ((answer, asked) = await Forward(query, tcp, name, own)).Item1 is { } fresh && own is null) Cache?.Put(query, name, end, fresh);
            // What the answer holds, kept or fresh: a name it is an alias of that the rules block (a tracker under the
            // site's own name), or what the home's own look finds.
            if (answer is not null && Inside(name, answer, client, unfiltered) is { } inside)
            {
                by = inside; cached = false; asked = null;
                Interlocked.Increment(ref Blocked);
                answer = BlockedAnswer(query, end, type);
            }
            // An encrypted upstream's answer can be bigger than this UDP client takes: it asks again over TCP.
            else if (answer?.Length > max) answer = DnsPacket.Truncated(query, end);
            if (answer is null && ServFailWhenNoAnswer) answer = DnsPacket.Error(query, end, DnsPacket.ServFail);
        }
        else
        {
            Interlocked.Increment(ref Blocked);
            answer = BlockedAnswer(query, end, type);
        }
        // Time to answer as the asking program sees it: next to nothing when blocked, the upstream's round trip otherwise.
        double ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
        var now = DateTime.Now;
        var entry = new QueryEntry(now, name, DnsPacket.TypeName(type), by, ms, by is null && local is null && (answer is null || answer[3] == (0x80 | DnsPacket.ServFail)), client, cached, local is not null && by is null, by is null ? note : null, asked);
        Remember(entry);
        Stats?.Record(name, by, ms, now);
        Answered?.Invoke(entry);
        return answer;
    }

    /// <summary>
    /// An alias's answer: the CNAME, then the target's addresses as this server answers them (another local record,
    /// blocked, kept, or asked upstream). One step only: an alias of an alias isn't followed. SERVFAIL when the target
    /// gets no answer.
    /// </summary>
    async Task<byte[]> Alias(byte[] query, int end, ushort type, string target, bool tcp, IPAddress? client)
    {
        var q = DnsPacket.Query(target, type);
        int qend = q.Length;
        byte[]? got = Local?.Invoke(q, target, type, qend, client) is { Answer: { } mine } ? mine
            : Rules.Blocker(target) is not null ? DnsPacket.Blocked(q, qend, type)
            : Cache?.Get(q, target, qend, ushort.MaxValue);
        if (got is null && (got = (await Forward(q, tcp, target)).Answer) is not null) Cache?.Put(q, target, qend, got);
        return got is null || (got[3] & 0x0F) is not (0 or DnsPacket.NxDomain)
            ? DnsPacket.Error(query, end, DnsPacket.ServFail)
            : DnsPacket.WithAlias(query, end, target, got, 60);
    }

    /// <summary>The log in memory emptied (Net Labs Home's "Clear the log").</summary>
    public void ClearLog() => log.Clear();

    void Remember(QueryEntry e)
    {
        log.Enqueue(e);
        while (log.Count > LogSize) log.TryDequeue(out _);
    }

    /// <summary>The answer for a blocked name, as <see cref="BlockMode"/> says, or with the page's address (<see cref="PageAddress"/>; A or AAAA as it is, nothing else).</summary>
    public byte[] BlockedAnswer(ReadOnlySpan<byte> query, int questionEnd, ushort type) =>
        PageAddress is { } page && arrivedAt.Value is { } at && page(at) is { } here ? DnsPacket.WithAddresses(query, questionEnd, type, [here], 10)
        : BlockMode switch
    {
        1 => DnsPacket.Error(query, questionEnd, DnsPacket.NxDomain),
        2 => DnsPacket.Error(query, questionEnd, DnsPacket.Refused),
        _ => DnsPacket.Blocked(query, questionEnd, type),
    };

    /// <summary>What blocks an answer by what is in it: a name it is an alias of, for the rules; then the home's own look.</summary>
    string? Inside(string name, byte[] answer, IPAddress? client, bool unfiltered)
    {
        if (!unfiltered)
            foreach (string target in DnsPacket.AliasTargets(answer))
                if (Rules.Blocker(target) is { } list) return list;
        return Inspect?.Invoke(name, answer, client);
    }

    readonly ConcurrentDictionary<string, bool> renewing = new();

    /// <summary>A kept answer past its time, asked again behind the one who got it, once per name at a time.</summary>
    async Task Renew(byte[] query, string name, int end, bool tcp)
    {
        string key = name + "|" + BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(end - 4));
        if (!renewing.TryAdd(key, true)) return;
        try { if ((await Forward(query, tcp, name)).Answer is { } fresh) Cache?.Put(query, name, end, fresh); }
        finally { renewing.TryRemove(key, out _); }
    }

    /// <summary>
    /// The first upstream's answer that comes, or null when none does (the client then asks again or tries its next
    /// server). In order, each given 2.5 seconds (one alone gets 4); or, with <see cref="Race"/>, all at once. When
    /// none answers, the fallback servers, in order.
    /// </summary>
    async Task<(byte[]? Answer, string? By)> Forward(byte[] query, bool tcp, string name, Upstream[]? own = null)
    {
        var routed = Route?.Invoke(name);
        var list = routed is { } one ? [one] : own ?? Upstreams;
        if (routed is null && Race && list.Length > 1)
        {
            if (await Fastest(list, query, tcp) is { Answer: not null } first) return first;
        }
        else foreach (var upstream in list.Length == 1 ? list : [.. list.OrderBy(u => u.Down)])   // stable: in order, the failed ones last
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
            timeout.CancelAfter(list.Length == 1 ? 4000 : 2500);
            if (await upstream.Ask(query, tcp, timeout.Token) is { } answer) return (answer, upstream.Text);
            if (stop.IsCancellationRequested) break;
        }
        if (routed is null)
            foreach (var upstream in Fallback)
            {
                if (stop.IsCancellationRequested) break;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                timeout.CancelAfter(3000);
                if (await upstream.Ask(query, tcp, timeout.Token) is { } answer) return (answer, upstream.Text);
            }
        return (null, null);
    }

    /// <summary>
    /// Every upstream asked at once; the first answer wins. The others are left to finish on their own (cut short, they
    /// would count as not answering), within the same 4 seconds.
    /// </summary>
    async Task<(byte[]? Answer, string? By)> Fastest(Upstream[] list, byte[] query, bool tcp)
    {
        var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        timeout.CancelAfter(4000);
        var asking = list.Select(async u => (Answer: await u.Ask(query, tcp, timeout.Token), By: (string?)u.Text)).ToList();
        _ = Task.WhenAll(asking).ContinueWith(_ => timeout.Dispose(), TaskScheduler.Default);
        var left = new List<Task<(byte[]? Answer, string? By)>>(asking);
        while (left.Count > 0)
        {
            var done = await Task.WhenAny(left);
            left.Remove(done);
            if ((await done).Answer is not null) return await done;
        }
        return (null, null);
    }

    internal static async Task<byte[]?> ReadFramed(Stream s, CancellationToken ct = default)
    {
        var len = new byte[2];
        if (!await ReadAll(s, len, ct)) return null;
        var m = new byte[BinaryPrimitives.ReadUInt16BigEndian(len)];
        return m.Length > 0 && await ReadAll(s, m, ct) ? m : null;
    }

    static async Task<bool> ReadAll(Stream s, byte[] buffer, CancellationToken ct)
    {
        try { await s.ReadExactlyAsync(buffer, ct); return true; }
        catch (EndOfStreamException) { return false; }
    }

    internal static async Task WriteFramed(Stream s, byte[] m, CancellationToken ct = default)
    {
        var framed = new byte[m.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)m.Length);
        m.CopyTo(framed, 2);
        await s.WriteAsync(framed, ct);
    }

    public void Dispose()
    {
        stop.Cancel();
        foreach (var s in sockets) s.Dispose();
    }
}

/// <summary>
/// Filter lists downloaded from their address and kept next to the settings, like AdGuard Home's. The copies are in the
/// user's folder, where any of their programs can put links, and a list's address (so its copy's name) can come from
/// Claude's connector: so they are read, written and deleted only through UserFile, never through a link.
/// </summary>
public static class FilterLists
{
    static readonly HttpClient http = new() { Timeout = TimeSpan.FromSeconds(60) };
    const long MaxSize = 64 * 1024 * 1024;
    static readonly string Folder = Path.Combine(Settings.Folder, "lists");

    static string CachePath(string source) =>
        Path.Combine(Folder, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(source)))[..16] + ".txt");

    /// <summary>An http(s) address or a file on this computer; anything else is refused.</summary>
    public static bool IsValidSource(string source) =>
        Uri.TryCreate(source, UriKind.Absolute, out var u) && (u.Scheme is "http" or "https" || u.IsFile);

    /// <summary>
    /// The lists pasted into the box, in order and once each: one per line, separated by commas (Pi-hole's way) or by
    /// spaces. A path may hold spaces, and Explorer's "Copy as path" quotes come off; a file becomes its file:// address.
    /// From # or ! to the end of a line is a comment, as in the lists themselves.
    /// </summary>
    public static List<string> SplitSources(string input)
    {
        var found = new List<string>();
        foreach (var line in input.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            // ponytail: a comma inside an address splits it; no list address seen so far has one
            var words = line.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .SelectMany(piece => File.Exists(piece.Trim('"', '\'')) ? [piece] : piece.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                .Select(word => word.Trim('"', '\''))
                .TakeWhile(word => !word.StartsWith('#') && !word.StartsWith('!'));
            foreach (var word in words)
            {
                string s = File.Exists(word) ? new Uri(Path.GetFullPath(word)).AbsoluteUri : word;
                if (!found.Contains(s, StringComparer.OrdinalIgnoreCase)) found.Add(s);
            }
        }
        return found;
    }

    static readonly System.Text.RegularExpressions.Regex TitleLine =
        new(@"^[!#][ \t]*Title[ \t]*:[ \t]*(\S.*?)\s*$", System.Text.RegularExpressions.RegexOptions.Multiline | System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>
    /// A list's name, so nobody has to type one: its own "! Title: …" (Adblock) or "# Title: …" (hosts) line, else
    /// <see cref="NameFrom"/>.
    /// </summary>
    public static string NameFor(string source, string text)
    {
        var title = TitleLine.Match(text, 0, Math.Min(text.Length, 4096));
        if (title.Success && title.Groups[1].Length <= 80) return title.Groups[1].Value;
        return NameFrom(new Uri(source));
    }

    // File names that say nothing about which list it is, and folders that don't either.
    static readonly HashSet<string> GenericFiles = new(StringComparer.OrdinalIgnoreCase)
        { "list", "list.txt", "hosts", "hosts.txt", "domains", "domains.txt", "domains.list", "blocklist", "blocklist.txt", "block.txt",
          "filter.txt", "filters.txt", "rules.txt", "all.txt", "adblock.txt", "abp.txt", "index.txt", "output.txt" };
    static readonly HashSet<string> GenericFolders = new(StringComparer.OrdinalIgnoreCase)
        { "master", "main", "raw", "refs", "heads", "blob", "-", "src", "data", "dist", "build", "output", "lists", "list", "files", "download", "downloads", "release", "releases" };

    /// <summary>
    /// A name from the address alone: the file, or for a generic one ("list.txt", "hosts") the nearest folder that says
    /// which list it is; then where it comes from: the project for GitHub, GitLab, Codeberg and jsDelivr addresses (whose
    /// site says nothing), else the site. "…/hectorm/hmirror/master/data/adaway.org/list.txt" is "adaway.org (hectorm/hmirror)".
    /// </summary>
    public static string NameFrom(Uri u)
    {
        if (u.IsFile) return Path.GetFileName(u.LocalPath);
        var parts = u.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.UnescapeDataString).ToList();
        string from = u.Host;
        int skip = 0;
        if (u.Host is "raw.githubusercontent.com" or "github.com" or "gitlab.com" or "codeberg.org" && parts.Count >= 3) { from = $"{parts[0]}/{parts[1]}"; skip = 2; }
        else if (u.Host == "cdn.jsdelivr.net" && parts.Count >= 4 && parts[0] == "gh") { from = $"{parts[1]}/{parts[2].Split('@')[0]}"; skip = 3; }
        var rest = parts.Skip(skip).ToList();
        string file = rest.Count > 0 ? rest[^1] : "";
        if (GenericFiles.Contains(file))
            for (int i = rest.Count - 2; i >= 0; i--)
                if (!GenericFolders.Contains(rest[i])) { file = rest[i]; break; }
        return file.Length > 0 ? $"{file} ({from})" : from;
    }

    /// <summary>
    /// Lists named before by the address alone were "file (site)", so the many lists of one GitHub project were all
    /// "list.txt (raw.githubusercontent.com) (2)", "(3)"…: those get <see cref="NameFrom"/>'s name instead, once. A list
    /// named from its own title, or any other way, keeps its name. True when one was renamed.
    /// </summary>
    public static bool Rename(List<FilterList> lists)
    {
        bool changed = false;
        foreach (var list in lists)
        {
            if (!Uri.TryCreate(list.Source, UriKind.Absolute, out var u) || u.IsFile) continue;
            string file = Path.GetFileName(u.AbsolutePath), old = file.Length > 0 ? $"{file} ({u.Host})" : u.Host;
            if (list.Name != old && !System.Text.RegularExpressions.Regex.IsMatch(list.Name, "^" + System.Text.RegularExpressions.Regex.Escape(old) + @" \(\d+\)$")) continue;
            string name = NameFrom(u), unique = name;
            for (int i = 2; lists.Any(o => o != list && o.Name == unique); i++) unique = $"{name} ({i})";
            if (unique == list.Name) continue;
            list.Name = unique;
            changed = true;
        }
        return changed;
    }

    /// <summary>
    /// The copy kept of a list; null when there is none yet, or it can't be read now (locked, or bigger than any list
    /// Net Labs would have saved): as if never downloaded.
    /// </summary>
    public static string? Cached(string source)
    {
        try { return UserFile.Read(CachePath(source), MaxSize); }   // in the user's folder: with their rights, never through a link
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>Downloads (or reads) the list and keeps a copy. Throws with the reason when it can't.</summary>
    public static async Task<string> Fetch(string source)
    {
        if (!IsValidSource(source)) throw new ArgumentException("A list is an http(s) address or a file path.");
        var uri = new Uri(source);
        string text;
        if (uri.IsFile)
        {
            // A list file of the user's is read with the user's rights: a file of Windows' they may not read stays unread.
            text = await Task.Run(() => UserFile.AsUser(() => new FileInfo(uri.LocalPath).Length > MaxSize
                ? throw new InvalidDataException("The list is over 64 MB.") : File.ReadAllText(uri.LocalPath)));
        }
        else
        {
            using var r = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead);
            r.EnsureSuccessStatusCode();
            if (r.Content.Headers.ContentLength > MaxSize) throw new InvalidDataException("The list is over 64 MB.");
            using var body = await r.Content.ReadAsStreamAsync();
            var buffer = new MemoryStream();
            var chunk = new byte[81920];
            for (int n; (n = await body.ReadAsync(chunk)) > 0;)
            {
                buffer.Write(chunk, 0, n);
                if (buffer.Length > MaxSize) throw new InvalidDataException("The list is over 64 MB.");
            }
            text = Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        }
        await Task.Run(() => UserFile.Write(CachePath(source), text));
        return text;
    }

    /// <summary>The kept copy of a list taken out; one that can't be deleted now (open elsewhere) stays, and nothing reads it.</summary>
    public static void Forget(string source)
    {
        try { UserFile.Delete(CachePath(source)); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}
