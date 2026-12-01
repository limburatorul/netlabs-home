using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using NetLabs;

namespace NetLabsHome;

/// <summary>
/// The upstream server "recursive": names found from the root servers down, asking each zone's own servers, with no
/// provider between (what Pi-hole does with Unbound). The zones' servers are kept for as long as their records say
/// (a day at most), so most names need one or two questions; the answers themselves are kept by the cache as usual.
/// Glue is taken only for names inside the zone that gives it; each question goes out from a new random port with a
/// random id. ponytail: no DNSSEC validation, IPv4 servers only, no QNAME minimisation; add them when asked for.
/// </summary>
public static class Recursive
{
    // the root servers, and the port every DNS server answers on (both other in the self-test's own small internet)
    internal static IPAddress[] Roots = [.. new[] { "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241",
        "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33" }.Select(IPAddress.Parse)];

    internal static int Port = 53;

    /// <summary>
    /// Set when a root server gave an answer instead of a referral: the network sends port 53 elsewhere (a router
    /// or a provider that catches DNS), so asking the roots can't work from here.
    /// </summary>
    public static string? Problem { get; private set; }

    /// <summary>A zone's servers, kept until then. "" is the root.</summary>
    static readonly ConcurrentDictionary<string, (IPAddress[] Servers, DateTime Until)> zones = new();

    public sealed record Record(string Name, ushort Type, ushort Class, uint Ttl, byte[] Data);
    internal sealed record Message(ushort Flags, int Rcode, string Question, ushort QuestionType, List<Record> Answers, List<Record> Authority, List<Record> Additional);

    /// <summary>The answer to a device's query, in its own id, or null when the name couldn't be found (SERVFAIL then).</summary>
    public static async Task<byte[]?> Ask(byte[] query, CancellationToken ct)
    {
        if (Read(query) is not { } q) return null;
        var (rcode, answers, authority) = await Resolve(q.Question, q.QuestionType, 0, ct);
        if (rcode < 0) return null;
        // the device's id and question, recursion asked for and given
        return Write(BinaryPrimitives.ReadUInt16BigEndian(query), (ushort)(0x8080 | (q.Flags & 0x0100) | rcode), q.Question, q.QuestionType, answers, authority);
    }

    static async Task<(int Rcode, List<Record> Answers, List<Record> Authority)> Resolve(string name, ushort type, int depth, CancellationToken ct)
    {
        if (depth > 6) return (-1, [], []);
        var (zone, servers) = Closest(name);
        for (int step = 0; step < 24; step++)
        {
            if (await AskAny(servers, name, type, ct) is not { } m) return (-1, [], []);
            if (m.Rcode == 3) return (3, [], m.Authority);                                     // no such name
            if (m.Rcode != 0) return (-1, [], []);
            if (m.Answers.Count > 0)
            {
                // the aliases this server gave, followed; then the name they end at, if it gave nothing for it
                var answers = new List<Record>(m.Answers);
                string at = name;
                for (int i = 0; i < 10 && !answers.Any(r => Same(r.Name, at) && r.Type == type) && answers.FirstOrDefault(r => Same(r.Name, at) && r.Type == 5) is { } alias; i++)
                    at = NameAt(alias.Data, 0, out _);
                if (Same(at, name) || answers.Any(r => Same(r.Name, at) && r.Type == type) || type == 5) return (0, answers, []);
                var (rcode, more, authority) = await Resolve(at, type, depth + 1, ct);
                return rcode < 0 ? (-1, [], []) : (rcode, [.. answers, .. more], authority);
            }
            // a referral: servers of a zone nearer the name
            var ns = m.Authority.Where(r => r.Type == 2 && Inside(name, r.Name) && r.Name.Length > zone.Length).ToList();
            if (ns.Count == 0)   // the name is there without that kind of record (its zone's SOA says so), or the server is lame
                return m.Authority.Any(r => r.Type == 6) || m.Authority.Count == 0 && (m.Flags & 0x0400) != 0 ? (0, [], m.Authority) : (-1, [], []);
            string cut = ns[0].Name.ToLowerInvariant();
            var names = ns.Where(r => Same(r.Name, cut)).Select(r => NameAt(r.Data, 0, out _).ToLowerInvariant()).ToList();
            // glue only for names inside the zone given: anything else could be a lie about another zone
            var glue = m.Additional.Where(r => r.Type == 1 && r.Data.Length == 4 && names.Any(n => Same(n, r.Name)) && Inside(r.Name, cut)).Select(r => new IPAddress(r.Data)).Distinct().ToArray();
            if (glue.Length == 0)
            {
                foreach (string server in names.OrderBy(_ => RandomNumberGenerator.GetInt32(1000)).Take(3))
                {
                    var (rc, found, _) = await Resolve(server, 1, depth + 1, ct);
                    glue = [.. found.Where(r => r.Type == 1 && r.Data.Length == 4).Select(r => new IPAddress(r.Data))];
                    if (rc == 0 && glue.Length > 0) break;
                }
                if (glue.Length == 0) return (-1, [], []);
            }
            uint ttl = Math.Min(ns.Min(r => r.Ttl), 86_400);
            // every zone ever visited would stay otherwise (tens of thousands in a few months): the expired ones go
            if (zones.Count > 5000)
                foreach (var (key, kept) in zones) if (kept.Until < DateTime.UtcNow) zones.TryRemove(key, out _);
            zones[cut] = (glue, DateTime.UtcNow.AddSeconds(Math.Max(ttl, 60)));
            (zone, servers) = (cut, glue);
        }
        return (-1, [], []);
    }

    static (string Zone, IPAddress[] Servers) Closest(string name)
    {
        string n = name.ToLowerInvariant().TrimEnd('.');
        while (n.Length > 0)
        {
            if (zones.TryGetValue(n, out var z) && z.Until > DateTime.UtcNow) return (n, z.Servers);
            int dot = n.IndexOf('.');
            n = dot < 0 ? "" : n[(dot + 1)..];
        }
        return ("", Roots);
    }

    static bool Same(string a, string b) => string.Equals(a.TrimEnd('.'), b.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);
    static bool Inside(string name, string zone)
    {
        name = name.TrimEnd('.'); zone = zone.TrimEnd('.');
        return zone.Length == 0 || Same(name, zone) || name.EndsWith("." + zone, StringComparison.OrdinalIgnoreCase);
    }

    // Up to three of the servers, in a random order, 1.5 seconds each; over TCP when the answer was cut.
    static async Task<Message?> AskAny(IPAddress[] servers, string name, ushort type, CancellationToken ct)
    {
        foreach (var server in servers.OrderBy(_ => RandomNumberGenerator.GetInt32(1000)).Take(3))
        {
            ushort id = (ushort)RandomNumberGenerator.GetInt32(65536);
            byte[] question = Write(id, 0, name, type, [], [], edns: true);
            foreach (bool tcp in new[] { false, true })
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(1500);
                byte[]? r;
                try { r = await Upstream.Plain(question, new IPEndPoint(server, Port), tcp, limit.Token); }
                catch (Exception x) when (x is OperationCanceledException or SocketException or IOException) { break; }
                if (r is null || Read(r) is not { } m || BinaryPrimitives.ReadUInt16BigEndian(r) != id || !Same(m.Question, name) || m.QuestionType != type) break;
                if ((m.Flags & 0x0200) != 0 && !tcp) continue;   // cut: again over TCP
                if (Roots.Contains(server))
                {
                    // a root server never offers recursion, nor answers a name of a zone below it: one that does is someone else
                    bool caught = (m.Flags & 0x0080) != 0 || m.Answers.Count > 0 && name.Contains('.');
                    Problem = caught ? "This network sends DNS (port 53) to another server than the one asked: the router or the provider catches it. "
                        + "Asking the root servers can't work from here: let this server's port 53 through in the router, or choose another upstream server." : null;
                    if (caught) { Console.WriteLine("Recursive: " + Problem); return null; }
                }
                if (m.Rcode is 2 or 5) break;                     // SERVFAIL, REFUSED: another server
                return m;
            }
        }
        return null;
    }

    // ---------------- the messages: read, and written without compression ----------------

    internal static Message? Read(byte[] p)
    {
        try
        {
            ushort flags = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(2));
            int qd = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(4)), an = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(6)),
                ns = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(8)), ar = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(10));
            if (qd != 1) return null;
            int at = 12;
            string question = NameAt(p, at, out at);
            ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(at));
            at += 4;
            List<Record> Section(int count)
            {
                var list = new List<Record>();
                for (int i = 0; i < count; i++)
                {
                    string owner = NameAt(p, at, out at);
                    ushort type = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(at)), cls = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(at + 2));
                    uint ttl = BinaryPrimitives.ReadUInt32BigEndian(p.AsSpan(at + 4));
                    int length = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(at + 8));
                    at += 10;
                    if (at + length > p.Length) throw new IndexOutOfRangeException();
                    list.Add(new(owner, type, cls, ttl, Plain(p, at, length, type)));
                    at += length;
                }
                return list;
            }
            var answers = Section(an); var authority = Section(ns); var additional = Section(ar);
            return new(flags, flags & 0x0F, question, qtype, answers, authority, additional);
        }
        catch (Exception x) when (x is IndexOutOfRangeException or ArgumentOutOfRangeException or FormatException) { return null; }
    }

    // The data of a record with the names in it written out (they may point into the message they came in).
    static byte[] Plain(byte[] p, int at, int length, ushort type)
    {
        var out_ = new List<byte>();
        int end = at + length;
        void Name() { out_.AddRange(Wire(NameAt(p, at, out at))); }
        void Copy(int n) { out_.AddRange(p.AsSpan(at, n).ToArray()); at += n; }
        switch (type)
        {
            case 2 or 5 or 12: Name(); break;                                      // NS, CNAME, PTR
            case 15: Copy(2); Name(); break;                                       // MX
            case 33: Copy(6); Name(); break;                                       // SRV
            case 6: Name(); Name(); Copy(20); break;                               // SOA
            default: Copy(length); break;
        }
        if (at != end) throw new FormatException();
        return [.. out_];
    }

    public static string NameAt(byte[] p, int at, out int next)
    {
        var labels = new List<string>();
        next = -1;
        for (int jumps = 0; ;)
        {
            int len = p[at];
            if (len == 0) { if (next < 0) next = at + 1; break; }
            if ((len & 0xC0) == 0xC0)
            {
                if (next < 0) next = at + 2;
                if (++jumps > 20) throw new FormatException();
                at = ((len & 0x3F) << 8) | p[at + 1];
                continue;
            }
            if (len > 63) throw new FormatException();
            labels.Add(Encoding.ASCII.GetString(p, at + 1, len));
            at += len + 1;
            if (labels.Count > 127) throw new FormatException();
        }
        return string.Join('.', labels);
    }

    internal static byte[] Wire(string name)
    {
        var b = new List<byte>();
        foreach (string label in name.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries)) { b.Add((byte)label.Length); b.AddRange(Encoding.ASCII.GetBytes(label)); }
        b.Add(0);
        return [.. b];
    }

    internal static byte[] Write(ushort id, ushort flags, string name, ushort type, List<Record> answers, List<Record> authority, bool edns = false, List<Record>? additional = null)
    {
        var b = new List<byte>();
        void U16(int v) { b.Add((byte)(v >> 8)); b.Add((byte)v); }
        additional ??= [];
        U16(id); U16(flags); U16(1); U16(answers.Count); U16(authority.Count); U16(additional.Count + (edns ? 1 : 0));
        b.AddRange(Wire(name)); U16(type); U16(1);
        foreach (var r in answers.Concat(authority).Concat(additional))
        {
            b.AddRange(Wire(r.Name)); U16(r.Type); U16(r.Class);
            b.Add((byte)(r.Ttl >> 24)); b.Add((byte)(r.Ttl >> 16)); b.Add((byte)(r.Ttl >> 8)); b.Add((byte)r.Ttl);
            U16(r.Data.Length); b.AddRange(r.Data);
        }
        if (edns) { b.Add(0); U16(41); U16(1232); b.AddRange(new byte[6]); }   // OPT: answers up to 1232 bytes over UDP
        return [.. b];
    }
}
