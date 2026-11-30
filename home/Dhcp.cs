using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NetLabsHome;

/// <summary>The DHCP server's settings: the addresses it gives out, and the fixed ones.</summary>
public sealed class DhcpSettings
{
    public bool Enabled { get; set; }
    public string From { get; set; } = "";
    public string To { get; set; } = "";
    /// <summary>The router the devices are sent to; empty: this server's own gateway.</summary>
    public string Router { get; set; } = "";
    public int LeaseHours { get; set; } = 24;
    /// <summary>Fixed addresses, one per line: "aa:bb:cc:dd:ee:ff 192.168.1.50".</summary>
    public string Fixed { get; set; } = "";
    /// <summary>A second DNS server the devices are given after this one (a second Net Labs Home); empty: none.</summary>
    public string SecondDns { get; set; } = "";
}

/// <summary>
/// A DHCP server for the home network (IPv4), for routers that don't let their DNS server be changed: it gives every
/// device an address, the router, and this filter as its DNS server. One network: the one of this server's address
/// that the range is in. It won't start beside another DHCP server (two of them hand out clashing addresses).
/// ponytail: an address is not pinged before it is given; keep the range clear of devices set by hand
/// </summary>
public sealed class Dhcp(Store store) : IDisposable
{
    public sealed class Lease
    {
        public string Address { get; set; } = "";
        public string? Host { get; set; }
        public DateTime Expires { get; set; }
    }

    /// <summary>The network the server gives addresses on, worked out from the settings and this machine's addresses.</summary>
    public sealed record Net(IPAddress Server, IPAddress Mask, IPAddress Router, uint From, uint To, Dictionary<string, uint> Fixed, TimeSpan LeaseTime, IPAddress? SecondDns = null)
    {
        public bool InPool(uint a) => a >= From && a <= To;
    }

    readonly Lock gate = new();
    readonly List<Socket> sockets = [];
    Dictionary<string, Lease> leases = [];           // by MAC, as aa:bb:cc:dd:ee:ff
    readonly Dictionary<uint, DateTime> declined = [];   // addresses a device found taken: left alone for an hour
    Net? net;
    static readonly string File_ = Path.Combine(Store.Folder, "dhcp-leases.json");

    public bool Running { get; private set; }
    public string? Error { get; private set; }
    public Net? Network => net;
    public List<(string Mac, Lease Lease)> Leases() { lock (gate) return leases.Where(l => l.Value.Expires > DateTime.Now).Select(l => (l.Key, l.Value)).ToList(); }
    /// <summary>The MAC address of the device that holds an address now.</summary>
    public string? MacOf(string address) { lock (gate) return leases.FirstOrDefault(l => l.Value.Address == address && l.Value.Expires > DateTime.Now).Key; }
    /// <summary>The name a device gave when it asked for its address.</summary>
    public string? HostOf(string address) { lock (gate) return leases.Values.FirstOrDefault(l => l.Address == address && l.Expires > DateTime.Now)?.Host; }

    public static uint Number(IPAddress a) => BinaryPrimitives.ReadUInt32BigEndian(a.GetAddressBytes());
    public static IPAddress Address(uint n) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, n); return new IPAddress(b); }
    static bool V4(string text, out IPAddress a) => IPAddress.TryParse(text.Trim(), out a!) && a.AddressFamily == AddressFamily.InterNetwork && a.ToString() == text.Trim();

    /// <summary>The settings read against this machine's addresses: the network, or what is wrong with them.</summary>
    public static (Net? Net, string? Error) Read(DhcpSettings s)
    {
        if (!V4(s.From, out var from) || !V4(s.To, out var to)) return (null, "Give the first and the last address to hand out, like 192.168.1.100 and 192.168.1.200.");
        uint f = Number(from), t = Number(to);
        if (f > t || t - f >= 4096) return (null, "The last address comes after the first, with up to 4096 between them.");
        if (s.LeaseHours is < 1 or > 720) return (null, "An address is kept from 1 hour to 30 days.");
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback))
        {
            var p = nic.GetIPProperties();
            foreach (var u in p.UnicastAddresses.Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork))
            {
                uint mask = Number(u.IPv4Mask), me = Number(u.Address), network = me & mask;
                if (mask == 0 || (f & mask) != network || (t & mask) != network) continue;
                if (f == network || t == (network | ~mask)) return (null, "The range can't hold the network's own address or its broadcast address.");
                IPAddress? router = null;
                if (s.Router.Trim().Length > 0) { if (!V4(s.Router, out router) || (Number(router) & mask) != network) return (null, "The router's address isn't on this network."); }
                else router = p.GatewayAddresses.Select(g => g.Address).FirstOrDefault(g => g.AddressFamily == AddressFamily.InterNetwork && !g.Equals(IPAddress.Any));
                if (router is null) return (null, "This server knows no router on that network: give the router's address.");
                IPAddress? second = null;
                if (s.SecondDns.Trim().Length > 0 && (!V4(s.SecondDns, out second) || second.Equals(u.Address))) return (null, "The second DNS server is another address, like 192.168.1.3.");
                var fixedOnes = new Dictionary<string, uint>();
                foreach (var (line, i) in s.Fixed.Split('\n').Select((l, i) => (l.Split('#')[0].Trim(), i)).Where(l => l.Item1.Length > 0))
                {
                    var words = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (words.Length != 2 || Mac(words[0]) is not { } mac || !V4(words[1], out var a) || (Number(a) & mask) != network || a.Equals(u.Address))
                        return (null, $"Fixed addresses, line {i + 1}: a device's MAC address, then an address on this network, like \"aa:bb:cc:dd:ee:ff {Address(f)}\".");
                    if (fixedOnes.ContainsValue(Number(a)) && !fixedOnes.ContainsKey(mac)) return (null, $"Fixed addresses, line {i + 1}: {a} is another device's already.");
                    fixedOnes[mac] = Number(a);
                }
                return (new Net(u.Address, u.IPv4Mask, router, f, t, fixedOnes, TimeSpan.FromHours(s.LeaseHours), second), null);
            }
        }
        return (null, "That range isn't on a network this server has an address on. (In Docker, DHCP needs the host's network: network_mode: host.)");
    }

    static string? Mac(string text)
    {
        var hex = text.Replace(":", "").Replace("-", "");
        return hex.Length == 12 && hex.All(Uri.IsHexDigit) ? string.Join(':', Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2).ToLowerInvariant())) : null;
    }

    /// <summary>
    /// Starts, restarts or stops it, as the settings say now. Starting looks first for another DHCP server on the
    /// network, and doesn't start beside one.
    /// </summary>
    public async Task Apply()
    {
        Close();
        var s = store.Read(c => c.Dhcp);
        if (!s.Enabled) { Error = null; return; }
        var (n, error) = Read(s);
        if (n is null) { Fail(error!); return; }
        if (await Other(n.Server) is { } other) { Fail($"Another DHCP server answers on this network ({other}, usually the router). Turn its DHCP off first, then turn this one on."); return; }
        lock (gate)
        {
            try
            {
                if (File.Exists(File_)) leases = JsonSerializer.Deserialize<Dictionary<string, Lease>>(File.ReadAllText(File_)) ?? [];
            }
            catch (Exception x) when (x is JsonException or IOException) { leases = []; }
            try
            {
                // Two sockets on port 67: every address (the devices' broadcasts) and this server's own (renewals come
                // to it; and what is sent from it to 255.255.255.255 leaves by its network, whichever the default is).
                foreach (var bind in new[] { IPAddress.Any, n.Server })
                {
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { EnableBroadcast = true };
                    sockets.Add(socket);
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    socket.Bind(new IPEndPoint(bind, 67));
                }
            }
            catch (SocketException x) { foreach (var k in sockets) k.Dispose(); sockets.Clear(); Fail($"Port 67 couldn't be opened ({x.SocketErrorCode}): another DHCP server runs on this machine, or Net Labs Home has no right to it."); return; }
            net = n; Running = true; Error = null;
            foreach (var socket in sockets) _ = Serve(socket, sockets[1], n);
        }
        Console.WriteLine($"DHCP: giving out {Address(n.From)} to {Address(n.To)} on {n.Server}'s network, router {n.Router}");
    }

    void Fail(string error) { Error = error; Console.WriteLine("DHCP: " + error); }

    void Close()
    {
        lock (gate)
        {
            foreach (var s in sockets) s.Dispose();
            sockets.Clear();
            Running = false; net = null;
        }
    }

    public void Dispose() => Close();

    async Task Serve(Socket socket, Socket sender, Net n)
    {
        var buffer = new byte[1500];
        while (true)
        {
            SocketReceiveFromResult r;
            try { r = await socket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0)); }
            catch (Exception x) when (x is ObjectDisposedException or OperationCanceledException) { return; }
            catch (SocketException x) when (x.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) { return; }
            catch (SocketException) { continue; }
            (byte[] Reply, IPEndPoint To)? answer;
            lock (gate) answer = Answer(buffer.AsSpan(0, r.ReceivedBytes), n, DateTime.Now);
            if (answer is { } a) try { await sender.SendToAsync(a.Reply, SocketFlags.None, a.To); } catch (Exception x) when (x is SocketException or ObjectDisposedException) { }
        }
    }

    // ---------------- the protocol (RFC 2131) ----------------

    const byte Discover = 1, Offer = 2, Request = 3, Decline = 4, Ack = 5, Nak = 6, Release = 7, Inform = 8;
    static readonly byte[] Cookie = [99, 130, 83, 99];

    /// <summary>A message's options after the cookie: code → data. Null when the message isn't DHCP.</summary>
    public static Dictionary<byte, byte[]>? Options(ReadOnlySpan<byte> m)
    {
        if (m.Length < 240 || !m.Slice(236, 4).SequenceEqual(Cookie)) return null;
        var found = new Dictionary<byte, byte[]>();
        for (int at = 240; at < m.Length;)
        {
            byte code = m[at++];
            if (code == 255) break;
            if (code == 0) continue;
            if (at >= m.Length || at + 1 + m[at] > m.Length) return null;
            found[code] = m.Slice(at + 1, m[at]).ToArray();
            at += 1 + m[at];
        }
        return found;
    }

    /// <summary>The reply to a device's message and where it goes, or null when there is none. Changes the leases.</summary>
    public (byte[] Reply, IPEndPoint To)? Answer(ReadOnlySpan<byte> m, Net n, DateTime now)
    {
        if (Options(m) is not { } o || m[0] != 1 || m[1] != 1 || m[2] != 6 || !o.TryGetValue(53, out var kind) || kind.Length != 1) return null;
        string mac = string.Join(':', m.Slice(28, 6).ToArray().Select(b => b.ToString("x2")));
        uint ciaddr = BinaryPrimitives.ReadUInt32BigEndian(m[12..]), giaddr = BinaryPrimitives.ReadUInt32BigEndian(m[24..]);
        uint asked = o.TryGetValue(50, out var want) && want.Length == 4 ? BinaryPrimitives.ReadUInt32BigEndian(want) : ciaddr;
        bool forUs = !o.TryGetValue(54, out var id) || (id.Length == 4 && BinaryPrimitives.ReadUInt32BigEndian(id) == Number(n.Server));
        string? host = o.TryGetValue(12, out var h) && h.Length is > 0 and <= 63 ? new string(Encoding.ASCII.GetString(h).Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.').ToArray()) : null;
        if (host is { Length: 0 }) host = null;

        switch (kind[0])
        {
            case Discover:
                return Choose(mac, asked, n, now) is { } offer ? Reply(m, Offer, offer, n, giaddr, ciaddr) : null;
            case Request:
                if (!forUs) return null;   // it took another server's offer
                if (asked != 0 && Choose(mac, asked, n, now) == asked)
                {
                    leases[mac] = new Lease { Address = Address(asked).ToString(), Host = host ?? (leases.TryGetValue(mac, out var had) ? had.Host : null), Expires = now + n.LeaseTime };
                    Save();
                    return Reply(m, Ack, asked, n, giaddr, ciaddr);
                }
                return Reply(m, Nak, 0, n, giaddr, 0);
            case Decline:
                if (asked != 0) declined[asked] = now.AddHours(1);
                leases.Remove(mac); Save();
                return null;
            case Release:
                if (leases.Remove(mac)) Save();
                return null;
            case Inform:
                return ciaddr != 0 ? Reply(m, Ack, 0, n, giaddr, ciaddr) : null;
            default:
                return null;
        }
    }

    /// <summary>
    /// The address for a device: its fixed one; else the one it has; else the one it asks for when free; else the first
    /// free in the range (an address whose lease ended counts as free only when no other is). Null when none is left.
    /// </summary>
    uint? Choose(string mac, uint asked, Net n, DateTime now)
    {
        if (n.Fixed.TryGetValue(mac, out uint fixedOne)) return fixedOne;
        bool Usable(uint a, bool reuseEnded) => n.InPool(a) && a != Number(n.Server) && a != Number(n.Router) && !n.Fixed.ContainsValue(a)
            && !(declined.TryGetValue(a, out var until) && until > now)
            && !leases.Any(l => l.Key != mac && l.Value.Address == Address(a).ToString() && (!reuseEnded || l.Value.Expires > now));
        if (leases.TryGetValue(mac, out var mine) && IPAddress.TryParse(mine.Address, out var kept) && Usable(Number(kept), true)) return Number(kept);
        if (asked != 0 && Usable(asked, false)) return asked;
        foreach (bool reuseEnded in new[] { false, true })
            for (uint a = n.From; a <= n.To && a != 0; a++)
                if (Usable(a, reuseEnded)) return a;
        return null;
    }

    static (byte[], IPEndPoint) Reply(ReadOnlySpan<byte> m, byte kind, uint yours, Net n, uint giaddr, uint ciaddr)
    {
        var r = new byte[300];
        r[0] = 2; r[1] = 1; r[2] = 6;
        m.Slice(4, 4).CopyTo(r.AsSpan(4));       // the device's transaction id
        m.Slice(10, 2).CopyTo(r.AsSpan(10));     // its flags
        BinaryPrimitives.WriteUInt32BigEndian(r.AsSpan(16), yours);
        if (kind != Nak) n.Server.GetAddressBytes().CopyTo(r, 20);
        m.Slice(24, 4).CopyTo(r.AsSpan(24));     // the relay it came through
        m.Slice(28, 16).CopyTo(r.AsSpan(28));    // its hardware address
        Cookie.CopyTo(r, 236);
        int at = 240;
        void Put(byte code, ReadOnlySpan<byte> data) { r[at++] = code; r[at++] = (byte)data.Length; data.CopyTo(r.AsSpan(at)); at += data.Length; }
        Put(53, [kind]);
        Put(54, n.Server.GetAddressBytes());
        if (kind != Nak)
        {
            if (yours != 0)
            {
                Span<byte> seconds = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(seconds, (uint)n.LeaseTime.TotalSeconds);
                Put(51, seconds);
            }
            Put(1, n.Mask.GetAddressBytes());
            Put(3, n.Router.GetAddressBytes());
            // the point of it all: this filter is their DNS server (and the second one, when the first is down)
            Put(6, n.SecondDns is { } second ? [.. n.Server.GetAddressBytes(), .. second.GetAddressBytes()] : n.Server.GetAddressBytes());
        }
        r[at] = 255;
        // Through its relay; to its own address when it has one; else to everyone, since it has no address to be reached at.
        var to = giaddr != 0 ? new IPEndPoint(Address(giaddr), 67) : ciaddr != 0 ? new IPEndPoint(Address(ciaddr), 68) : new IPEndPoint(IPAddress.Broadcast, 68);
        return (r, to);
    }

    void Save()
    {
        if (store is null) return;   // the self-test's server keeps nothing
        try { File.WriteAllText(File_, JsonSerializer.Serialize(leases)); }
        catch (IOException x) { Console.WriteLine("DHCP leases: " + x.Message); }
    }

    /// <summary>
    /// Another DHCP server on the network: a DISCOVER sent as a device that doesn't exist, and three seconds for an
    /// offer. Its address when one answers; null when none does, or when this can't be asked (port 68 held). Port 68
    /// on every address: an offer comes by broadcast, which a socket on one address doesn't get.
    /// ponytail: asked on the default route's network; a server with two networks checks only that one
    /// </summary>
    static async Task<IPAddress?> Other(IPAddress from)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { EnableBroadcast = true };
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            socket.Bind(new IPEndPoint(IPAddress.Any, 68));
            var m = new byte[300];
            m[0] = 1; m[1] = 1; m[2] = 6;
            RandomNumberGenerator.Fill(m.AsSpan(4, 4));
            m[10] = 0x80;                                    // answer by broadcast
            m[28] = 0x02; RandomNumberGenerator.Fill(m.AsSpan(29, 5));   // a locally administered address nobody has
            Cookie.CopyTo(m, 236);
            m[240] = 53; m[241] = 1; m[242] = Discover; m[243] = 255;
            await socket.SendToAsync(m, SocketFlags.None, new IPEndPoint(IPAddress.Broadcast, 67));
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            var buffer = new byte[1500];
            while (true)
            {
                var r = await socket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), limit.Token);
                if (r.ReceivedBytes >= 240 && buffer[0] == 2 && buffer.AsSpan(4, 4).SequenceEqual(m.AsSpan(4, 4)) && r.RemoteEndPoint is IPEndPoint ep && !ep.Address.Equals(from)) return ep.Address;
            }
        }
        catch (OperationCanceledException) { return null; }
        catch (SocketException) { return null; }
    }
}
