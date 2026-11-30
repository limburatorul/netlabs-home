using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace NetLabs;

/// <summary>
/// One upstream DNS server, written the way AdGuard Home writes them:
///
///   1.1.1.1   1.1.1.1:5353   [2606:4700::1111]:53     plain DNS, over UDP (TCP when the client asked over TCP)
///   tls://one.one.one.one   tls://9.9.9.9:853        DNS over TLS (RFC 7858)
///   https://cloudflare-dns.com/dns-query             DNS over HTTPS (RFC 8484)
///
/// An encrypted server named by its host name is found by asking the bootstrap servers for it, never this machine's
/// own resolver: that may be the filter itself, which would then wait on itself.
/// </summary>
public sealed class Upstream
{
    public enum Kinds { Plain, Tls, Https, Recursive }

    /// <summary>
    /// What answers the server written "recursive" (Net Labs Home: from the root servers down, no provider); while
    /// it is null, "recursive" isn't a server.
    /// </summary>
    public static Func<byte[], CancellationToken, Task<byte[]?>>? Recursor;

    public string Text { get; }
    public Kinds Kind { get; }
    /// <summary>The plain server's address, or the encrypted one's when it is written as an address.</summary>
    public IPAddress? Address { get; }
    readonly string host = "";
    readonly int port;
    readonly Uri? uri;
    long downUntil;

    /// <summary>A plain server on port 53 (Net Labs' one upstream).</summary>
    public Upstream(IPAddress address) { Kind = Kinds.Plain; Address = address; port = 53; Text = address.ToString(); }

    Upstream(string text, Kinds kind, IPAddress? address, string host, int port, Uri? uri)
    { Text = text; Kind = kind; Address = address; this.host = host; this.port = port; this.uri = uri; }

    /// <summary>The server written in text, or a FormatException that says what is wrong with it.</summary>
    public static Upstream Parse(string text)
    {
        text = text.Trim();
        if (Recursor is not null && text.Equals("recursive", StringComparison.OrdinalIgnoreCase)) return new("recursive", Kinds.Recursive, null, "", 0, null);
        if (text.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || text.StartsWith("tls://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(text, UriKind.Absolute, out var u) || u.IdnHost.Length == 0 || u.UserInfo.Length > 0 || u.Fragment.Length > 0)
                throw new FormatException($"{text} isn't a server address.");
            var address = IPAddress.TryParse(u.IdnHost.Trim('[', ']'), out var a) ? a : null;
            if (u.Scheme == "tls")
            {
                if (u.AbsolutePath != "/" || u.Query.Length > 0) throw new FormatException($"{text}: a DNS-over-TLS server is tls://name or tls://name:port, with no path.");
                return new(text, Kinds.Tls, address, u.IdnHost, u.IsDefaultPort || u.Port <= 0 ? 853 : u.Port, null);
            }
            if (u.AbsolutePath == "/") u = new UriBuilder(u) { Path = "/dns-query" }.Uri;   // the path every DoH server uses
            return new(text, Kinds.Https, address, u.IdnHost, u.Port, u);
        }
        if (text.Contains("://")) throw new FormatException($"{text}: Net Labs Home asks plain DNS (an address), tls:// or https:// servers.");
        // An address, with a port or without: 1.1.1.1, 1.1.1.1:53, 2606:4700::1111, [2606:4700::1111]:53.
        string addressText = text, portText = "53";
        if (text.StartsWith('[') && text.IndexOf(']') is int close and > 0)
        {
            addressText = text[1..close];
            if (close + 1 < text.Length) portText = text[(close + 1)..].StartsWith(':') ? text[(close + 2)..] : "x";
        }
        else if (text.Count(c => c == ':') == 1) (addressText, portText) = (text[..text.IndexOf(':')], text[(text.IndexOf(':') + 1)..]);
        if (!IPAddress.TryParse(addressText, out var ip)
            || (ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() != addressText)   // "1.1" would be 1.0.0.1
            || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            throw new FormatException($"{text} isn't a DNS server: give its IP address (like 9.9.9.9), or tls://… or https://….");
        if (!int.TryParse(portText, out int p) || p is < 1 or > 65535) throw new FormatException($"{text}: the port is a number from 1 to 65535.");
        return new(text, Kinds.Plain, ip, addressText, p, null);
    }

    public IPEndPoint? EndPoint => Kind == Kinds.Plain ? new(Address!, port) : null;

    /// <summary>Failed lately: tried after the others, until 30 seconds have passed.</summary>
    public bool Down => Environment.TickCount64 < Interlocked.Read(ref downUntil);

    /// <summary>The server's answer, or null when it gives none in time.</summary>
    public async Task<byte[]?> Ask(byte[] query, bool tcp, CancellationToken ct)
    {
        try
        {
            byte[]? r = Kind switch
            {
                Kinds.Plain => await Plain(query, EndPoint!, tcp, ct),
                Kinds.Tls => await Tls(query, ct),
                Kinds.Recursive => await Recursor!(query, ct),
                _ => await Https(query, ct),
            };
            Interlocked.Exchange(ref downUntil, r is null ? Environment.TickCount64 + 30_000 : 0);
            return r;
        }
        catch (Exception e) when (e is OperationCanceledException or SocketException or IOException or HttpRequestException or AuthenticationException)
        {
            Interlocked.Exchange(ref downUntil, Environment.TickCount64 + 30_000);
            return null;
        }
    }

    internal static async Task<byte[]?> Plain(byte[] query, IPEndPoint server, bool tcp, CancellationToken ct)
    {
        if (tcp)
        {
            using var c = new TcpClient(server.AddressFamily);
            await c.ConnectAsync(server, ct);
            var s = c.GetStream();
            await DnsServer.WriteFramed(s, query, ct);
            return await DnsServer.ReadFramed(s, ct);
        }
        // A socket per query: a fresh random source port, and the answer can only come from where we asked.
        using var u = new UdpClient(server.AddressFamily);
        u.Connect(server);
        await u.SendAsync(query, ct);
        while (true)
        {
            var r = await u.ReceiveAsync(ct);
            if (r.Buffer.Length >= 2 && r.Buffer[0] == query[0] && r.Buffer[1] == query[1]) return r.Buffer;   // same ID
        }
    }

    // ---------------- DNS over TLS ----------------

    // Connections kept open between queries, one query at a time on each: a TLS handshake per name would cost
    // two round trips more. One quiet for 10 seconds is closed instead of used (servers drop them about then).
    readonly ConcurrentQueue<(SslStream Stream, long Since)> idle = new();

    async Task<byte[]?> Tls(byte[] query, CancellationToken ct)
    {
        while (idle.TryDequeue(out var kept))
        {
            if (Environment.TickCount64 - kept.Since < 10_000)
                try { return await AskOn(kept.Stream, query, ct); }
                catch (Exception e) when (e is IOException or ObjectDisposedException) { }   // closed by the server meanwhile: a new one
            await kept.Stream.DisposeAsync();
        }
        var address = Address ?? (await Bootstrap.Resolve(host, ct))[0];
        var tcp = new TcpClient(address.AddressFamily);
        try
        {
            await tcp.ConnectAsync(address, port, ct);
            var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
#if NETFRAMEWORK
            await ssl.AuthenticateAsClientAsync(host.Trim('[', ']'), ct);
#else
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host.Trim('[', ']') }, ct);
#endif
            return await AskOn(ssl, query, ct);
        }
        catch { tcp.Dispose(); throw; }
    }

    async Task<byte[]> AskOn(SslStream s, byte[] query, CancellationToken ct)
    {
        try
        {
            await DnsServer.WriteFramed(s, query, ct);
            var r = await DnsServer.ReadFramed(s, ct);
            if (r is null || r.Length < 2 || r[0] != query[0] || r[1] != query[1]) throw new IOException("The connection closed.");
            if (idle.Count < 16) idle.Enqueue((s, Environment.TickCount64)); else await s.DisposeAsync();
            return r;
        }
        catch { await s.DisposeAsync(); throw; }   // cut off midway: never used again
    }

    // ---------------- DNS over HTTPS ----------------

#if NETFRAMEWORK
    // ponytail: .NET Framework's handler looks the server's name up through Windows, which is this filter once it is on:
    // a DNS-over-HTTPS server is given by address there (https://1.1.1.1/dns-query) until the name goes through Bootstrap
    // (docs/windows7-plan.md). HTTP/1.1 only: 4.8 has no HTTP/2.
    static readonly HttpClient http = new(new HttpClientHandler
    {
        AutomaticDecompression = DecompressionMethods.None,
        // Windows 7 and 8 match a certificate to a host name only, never to an address, so https://1.1.1.1 fails there
        // with a certificate that names 1.1.1.1 in full. Everything else Windows checked must have passed (the chain,
        // the dates); only then is the address looked for among the certificate's own names.
        ServerCertificateCustomValidationCallback = (request, certificate, _, errors) =>
            errors == System.Net.Security.SslPolicyErrors.None
            || (errors == System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch && certificate is not null
                && IPAddress.TryParse(request.RequestUri.Host.Trim('[', ']'), out var address) && NamesAddress(certificate, address)),
    }) { Timeout = Timeout.InfiniteTimeSpan };

    /// <summary>Whether the certificate's subject alternative names hold that IP address (an iPAddress entry, RFC 5280 4.2.1.6).</summary>
    internal static bool NamesAddress(System.Security.Cryptography.X509Certificates.X509Certificate2 certificate, IPAddress address)
    {
        if (certificate.Extensions["2.5.29.17"] is not { } names) return false;
        byte[] d = names.RawData, want = address.GetAddressBytes();
        int at = 0;
        if (!Element(d, ref at, out int tag, out int length) || tag != 0x30 || at + length != d.Length) return false;   // SEQUENCE OF GeneralName
        while (at < d.Length)
        {
            if (!Element(d, ref at, out tag, out length)) return false;
            if (tag == 0x87 && length == want.Length && d.AsSpan(at, length).SequenceEqual(want)) return true;       // [7] iPAddress
            at += length;
        }
        return false;

        // One DER element's tag and length, leaving at on its content; false when it doesn't fit in what is left.
        static bool Element(byte[] d, ref int at, out int tag, out int length)
        {
            tag = length = 0;
            if (at + 2 > d.Length) return false;
            tag = d[at++];
            length = d[at++];
            if (length >= 0x80)
            {
                int count = length & 0x7F;
                if (count is 0 or > 2 || at + count > d.Length) return false;
                for (length = 0; count > 0; count--) length = length << 8 | d[at++];
            }
            return length <= d.Length - at;
        }
    }
#else
    static readonly HttpClient http = new(new SocketsHttpHandler
    {
        // The server's host name through the bootstrap servers, as for DNS over TLS.
        ConnectCallback = async (context, ct) =>
        {
            var addresses = await Bootstrap.Resolve(context.DnsEndPoint.Host, ct);
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try { await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, ct); return new NetworkStream(socket, ownsSocket: true); }
            catch { socket.Dispose(); throw; }
        },
        PooledConnectionIdleTimeout = TimeSpan.FromSeconds(60),
        AutomaticDecompression = DecompressionMethods.None,
    })
    {
        Timeout = Timeout.InfiniteTimeSpan,   // the caller's token decides
    };
#endif

    async Task<byte[]?> Https(byte[] query, CancellationToken ct)
    {
        // ID 0, as RFC 8484 asks, so answers can be cached on the way; the client's ID goes back on the answer.
        var body = (byte[])query.Clone();
        body[0] = 0; body[1] = 0;
        // HTTP/2: many queries on one connection (Quad9 answers nothing else). A request made by hand gets no default version.
        using var request = new HttpRequestMessage(HttpMethod.Post, uri)
#if NETFRAMEWORK
        { Content = new ByteArrayContent(body) };
#else
        { Content = new ByteArrayContent(body), Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
#endif
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        request.Headers.Accept.ParseAdd("application/dns-message");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > 65535) return null;
        var r = await response.Content.ReadAsByteArrayAsync(ct);
        if (r.Length < 12 || r.Length > 65535) return null;
        r[0] = query[0]; r[1] = query[1];
        return r;
    }

    public override string ToString() => Text;
}

/// <summary>
/// The addresses of encrypted upstream servers named by host name, asked of Quad9's and Cloudflare's plain servers
/// (AdGuard Home's way) and kept for as long as the answer says, 5 minutes to a day.
/// </summary>
public static class Bootstrap
{
    static readonly IPEndPoint[] Servers = [new(IPAddress.Parse("9.9.9.10"), 53), new(IPAddress.Parse("1.1.1.1"), 53)];
    static readonly ConcurrentDictionary<string, (IPAddress[] Addresses, long Until)> known = new(StringComparer.OrdinalIgnoreCase);

    // ponytail: IPv4 only (A); asking for AAAA too when a home network is IPv6-only
    public static async Task<IPAddress[]> Resolve(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host.Trim('[', ']'), out var ip)) return [ip];
        if (known.TryGetValue(host, out var k) && k.Until > Environment.TickCount64) return k.Addresses;
        foreach (var server in Servers)
        {
            byte[]? answer;
            using (var each = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                each.CancelAfter(1500);
                try { answer = await Upstream.Plain(DnsPacket.Query(host, DnsPacket.A), server, tcp: false, each.Token); }
                catch (Exception e) when (e is SocketException or OperationCanceledException && !ct.IsCancellationRequested) { continue; }
            }
            if (answer is null || (answer[3] & 0x0F) != 0 || DnsPacket.Records(answer) is not { } records) continue;
            // 0.0.0.0 is a filter's "blocked" (a network that stops DoH servers by name): no address.
            var a = records.Where(r => r.Section == 0 && r.Type == DnsPacket.A && r.DataLength == 4 && answer.AsSpan(r.DataAt, 4).ContainsAnyExcept((byte)0)).ToList();
            if (a.Count == 0) continue;
            uint ttl = a.Min(r => BinaryPrimitives.ReadUInt32BigEndian(answer.AsSpan(r.TtlAt)));
            var addresses = a.Select(r => new IPAddress(answer.AsSpan(r.DataAt, 4).ToArray())).ToArray();
            known[host] = (addresses, Environment.TickCount64 + Math.Clamp(ttl, 300u, 86400u) * 1000L);
            return addresses;
        }
        throw new SocketException((int)SocketError.HostNotFound);
    }
}
