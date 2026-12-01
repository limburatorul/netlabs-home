using System.Buffers.Text;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using NetLabs;

namespace NetLabsHome;

/// <summary>Encrypted DNS for the devices: the certificate, the ports, and the devices that may ask from outside the home.</summary>
public sealed class EncryptedSettings
{
    public bool Enabled { get; set; }
    /// <summary>The certificate with its chain, and its private key: each as PEM text, or the path of a PEM file (read again twice a day, for renewals).</summary>
    public string Certificate { get; set; } = "";
    public string Key { get; set; } = "";
    public int HttpsPort { get; set; } = 443;
    public int TlsPort { get; set; } = 853;
    public List<AwayDevice> Away { get; set; } = [];
}

/// <summary>A device that may ask from any address, by the token in its address: https://name/dns-query/token, or token.name for DNS over TLS.</summary>
public sealed class AwayDevice
{
    public string Name { get; set; } = "";
    public string Token { get; set; } = "";
    /// <summary>The profile whose settings it keeps away from home; none: the home's.</summary>
    public string? Profile { get; set; }
}

/// <summary>
/// DNS over TLS (port 853) and DNS over HTTPS (/dns-query on its own port, apart from the interface's: nothing else is
/// served there), answered by the same filter. For the home network as the plain DNS is, and for the devices away
/// from home that carry a token. Started and stopped as the settings change; a certificate that doesn't read, or a
/// port that is taken, is reported and leaves the rest of Net Labs Home running.
/// </summary>
public sealed class EncryptedDns(Store store, DnsFilter dns, BlockPage page) : IDisposable
{
    readonly Lock gate = new();
    CancellationTokenSource? stop;
    TcpListener? tls;
    WebApplication? https;
    Timer? renew;
    string? thumbprint;

    public bool Running { get; private set; }
    public string? Error { get; private set; }
    /// <summary>The names the certificate is for, and when it ends.</summary>
    public IReadOnlyList<string> Names { get; private set; } = [];
    public DateTime? Expires { get; private set; }

    const int MaxConnections = 200;
    static readonly TimeSpan Idle = TimeSpan.FromSeconds(30), Handshake = TimeSpan.FromSeconds(10);
    readonly SemaphoreSlim slots = new(MaxConnections);

    static string Pem(string value) => value.TrimStart().StartsWith("-----BEGIN", StringComparison.Ordinal) ? value : File.ReadAllText(value.Trim());
    public static bool IsPath(string value) => value.Trim().Length > 0 && !value.TrimStart().StartsWith("-----BEGIN", StringComparison.Ordinal);

    /// <summary>The certificate and its chain from the settings; throws with the reason when they don't read.</summary>
    public static (X509Certificate2 Leaf, X509Certificate2Collection Chain) Load(EncryptedSettings s)
    {
        string cert = Pem(s.Certificate);
        using var ephemeral = X509Certificate2.CreateFromPem(cert, Pem(s.Key));
        // Through PKCS#12, so the key is one TLS can use on every system (Windows refuses a key that was never stored).
        var leaf = X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), null);
        var chain = new X509Certificate2Collection();
        chain.ImportFromPem(cert);
        return (leaf, new X509Certificate2Collection(chain.Where(c => c.Thumbprint != leaf.Thumbprint).ToArray()));
    }

    /// <summary>What is wrong with these settings, or null: the ports, and a certificate with its key that read.</summary>
    public static string? Problem(EncryptedSettings s)
    {
        if (s.HttpsPort is < 1 or > 65535 || s.TlsPort is < 1 or > 65535 || s.HttpsPort == s.TlsPort) return "Two different ports, from 1 to 65535.";
        if (!s.Enabled) return null;
        if (s.Certificate.Trim().Length == 0 || s.Key.Trim().Length == 0) return "Encrypted DNS needs a certificate and its private key.";
        try { using var leaf = Load(s).Leaf; return leaf.NotAfter < DateTime.Now ? $"The certificate ended on {leaf.NotAfter:d}." : null; }
        catch (Exception x) when (x is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
        { return "The certificate and key don't read: " + x.Message; }
    }

    /// <summary>Starts, restarts or stops it, as the settings say now.</summary>
    public void Apply()
    {
        lock (gate)
        {
            Close();
            var s = store.Read(c => c.Encrypted);
            page.Apply();   // the page for blocked names gives 443 to DNS over HTTPS, or takes it back
            if (!s.Enabled) { Error = null; return; }
            try
            {
                var (leaf, chain) = Load(s);
                thumbprint = leaf.Thumbprint;
                Names = [.. DnsNames(leaf, leaf.GetNameInfo(X509NameType.DnsName, false))];
                Expires = leaf.NotAfter;
                stop = new CancellationTokenSource();

                tls = new TcpListener(IPAddress.IPv6Any, s.TlsPort);
                tls.Server.DualMode = true;
                tls.Start();
                var options = new SslServerAuthenticationOptions { ServerCertificateContext = SslStreamCertificateContext.Create(leaf, chain, offline: true) };
                _ = ServeTls(tls, options, stop.Token);

                var b = WebApplication.CreateSlimBuilder();
                b.Logging.AddFilter("Microsoft", LogLevel.Warning);
                b.WebHost.UseKestrelHttpsConfiguration();
                b.WebHost.ConfigureKestrel(k =>
                {
                    k.Limits.MaxRequestBodySize = ushort.MaxValue;
                    // on 443, the names that aren't this server's get the page for blocked names, with a certificate of their own
                    k.ListenAnyIP(s.HttpsPort, l => l.UseHttps(page.Tls(leaf, chain)));
                });
                https = b.Build();
                https.Use(page.Gate(leaf));
                https.Map("/dns-query/{token?}", OverHttps);
                https.StartAsync().GetAwaiter().GetResult();

                Running = true; Error = null;
                Console.WriteLine($"Encrypted DNS: TLS on port {s.TlsPort}, HTTPS on port {s.HttpsPort}, for {string.Join(", ", Names)}");
                // A certificate kept in a file is renewed there by whatever made it: looked at twice a day.
                if (IsPath(s.Certificate)) renew = new Timer(_ => Renew(), null, TimeSpan.FromHours(12), TimeSpan.FromHours(12));
            }
            catch (Exception x) when (x is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException or SocketException or AuthenticationException)
            {
                Close();
                Error = x is SocketException or IOException { InnerException: SocketException }
                    ? $"Port {s.TlsPort} or {s.HttpsPort} couldn't be opened ({x.Message}): another program holds it, or choose other ports."
                    : "The certificate and key don't read: " + x.Message;
                Console.WriteLine("Encrypted DNS: " + Error);
            }
        }
    }

    static IEnumerable<string> DnsNames(X509Certificate2 leaf, string subject) =>
        leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(e => e.EnumerateDnsNames()).DefaultIfEmpty(subject).Distinct();

    void Renew()
    {
        try { using var leaf = Load(store.Read(c => c.Encrypted)).Leaf; if (leaf.Thumbprint == thumbprint) return; }
        catch (Exception x) when (x is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException) { return; }   // kept as it is until the files read
        Apply();
    }

    void Close()
    {
        renew?.Dispose(); renew = null;
        stop?.Cancel(); stop = null;
        tls?.Dispose(); tls = null;
        if (https is { } app) { app.StopAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult(); app.DisposeAsync().AsTask().GetAwaiter().GetResult(); https = null; }
        Running = false; Names = []; Expires = null; thumbprint = null;
    }

    public void Dispose() { lock (gate) Close(); }

    /// <summary>
    /// Who may ask: anyone with a device's token (it then keeps its profile's settings wherever it is), or the home
    /// network, as for plain DNS. Allowed, and the profile the token names.
    /// </summary>
    (bool Allowed, string? Profile) Who(IPAddress from, string? token)
    {
        var device = AwayOf(token);
        return (device is not null || store.Allows(from), device?.Profile);
    }

    /// <summary>The device away from home this token is for, or null.</summary>
    public AwayDevice? AwayOf(string? token) => token is { Length: > 0 } ? store.Read(c => c.Encrypted.Away.FirstOrDefault(d => CryptographicOperations.FixedTimeEquals(
        System.Text.Encoding.ASCII.GetBytes(d.Token), System.Text.Encoding.ASCII.GetBytes(token.ToLowerInvariant())))) : null;

    /// <summary>
    /// A configuration profile for iPhone, iPad and Mac: their DNS set to this server's DNS over HTTPS, with a device's
    /// token (it keeps its settings away from home) or without (the home's). Null when encrypted DNS isn't running.
    /// </summary>
    public string? AppleProfile(AwayDevice? device)
    {
        if (!Running || Names.FirstOrDefault()?.TrimStart('*', '.') is not { Length: > 0 } name) return null;
        int port = store.Read(c => c.Encrypted.HttpsPort);
        string url = $"https://{name}{(port == 443 ? "" : ":" + port)}/dns-query" + (device is null ? "" : "/" + device.Token);
        string id = Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(url)))[..32];   // the same address, the same profile: installing again replaces it
        static string Uuid(string hex) => new Guid(Convert.FromHexString(hex)).ToString().ToUpperInvariant();
        static string X(string s) => System.Security.SecurityElement.Escape(s);
        string title = "Net Labs Home" + (device is null ? "" : " · " + device.Name);
        return $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
              <key>PayloadContent</key>
              <array>
                <dict>
                  <key>DNSSettings</key>
                  <dict>
                    <key>DNSProtocol</key><string>HTTPS</string>
                    <key>ServerURL</key><string>{X(url)}</string>
                  </dict>
                  <key>PayloadDisplayName</key><string>{X(title)}</string>
                  <key>PayloadIdentifier</key><string>app.protagonistlabs.netlabs-home.dns.{id}</string>
                  <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
                  <key>PayloadUUID</key><string>{Uuid(id)}</string>
                  <key>PayloadVersion</key><integer>1</integer>
                </dict>
              </array>
              <key>PayloadDescription</key><string>{X("Sends this device's DNS to Net Labs Home at " + name + ", encrypted.")}</string>
              <key>PayloadDisplayName</key><string>{X(title)}</string>
              <key>PayloadIdentifier</key><string>app.protagonistlabs.netlabs-home.{id}</string>
              <key>PayloadRemovalDisallowed</key><false/>
              <key>PayloadType</key><string>Configuration</string>
              <key>PayloadUUID</key><string>{Uuid(id[16..] + id[..16])}</string>
              <key>PayloadVersion</key><integer>1</integer>
            </dict>
            </plist>
            """;
    }

    static IPAddress Unmapped(IPAddress? a) => a is null ? IPAddress.None : a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;

    // ---------------- DNS over TLS ----------------

    async Task ServeTls(TcpListener listener, SslServerAuthenticationOptions options, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(ct); }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException) { return; }
            catch (SocketException) { continue; }
            if (!slots.Wait(0)) { client.Dispose(); continue; }
            _ = Task.Run(async () =>
            {
                using (client)
                try
                {
                    var from = Unmapped((client.Client.RemoteEndPoint as IPEndPoint)?.Address);
                    using var ssl = new SslStream(client.GetStream());
                    string? profile = null;
                    using (var limit = CancellationTokenSource.CreateLinkedTokenSource(ct))
                    {
                        limit.CancelAfter(Handshake);
                        // The name the device asks for carries its token (token.name) when it is away from home: no
                        // token and not at home, no handshake.
                        await ssl.AuthenticateAsServerAsync((_, hello, _, _) =>
                        {
                            (bool allowed, profile) = Who(from, hello.ServerName?.Split('.')[0]);
                            return allowed ? ValueTask.FromResult(options) : throw new AuthenticationException("Not a device of this home.");
                        }, null, limit.Token);
                    }
                    while (true)
                    {
                        using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        idle.CancelAfter(Idle);
                        if (await DnsServer.ReadFramed(ssl, idle.Token) is not { } query) break;
                        DnsFilter.AwayProfile.Value = profile;
                        if (await dns.Server.Resolve(query, from) is { } answer) await DnsServer.WriteFramed(ssl, answer, idle.Token);
                    }
                }
                catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException or OperationCanceledException or AuthenticationException) { }
                finally { slots.Release(); }
            });
        }
    }

    // ---------------- DNS over HTTPS (RFC 8484) ----------------

    async Task<IResult> OverHttps(HttpContext ctx, string? token)
    {
        var from = Unmapped(ctx.Connection.RemoteIpAddress);
        var (allowed, profile) = Who(from, token);
        if (!allowed) return Results.StatusCode(StatusCodes.Status403Forbidden);
        byte[] query;
        if (HttpMethods.IsGet(ctx.Request.Method))
        {
            string text = ctx.Request.Query["dns"].ToString();
            if (text.Length is 0 or > 90_000 || !Base64Url.IsValid(text)) return Results.BadRequest();
            query = Base64Url.DecodeFromChars(text);
        }
        else if (HttpMethods.IsPost(ctx.Request.Method) && ctx.Request.ContentType == "application/dns-message")
        {
            using var body = new MemoryStream();
            await ctx.Request.Body.CopyToAsync(body, ctx.RequestAborted);   // Kestrel stops it at 64 KB
            query = body.ToArray();
        }
        else return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        DnsFilter.AwayProfile.Value = profile;
        return await dns.Server.Resolve(query, from) is { } answer ? Results.Bytes(answer, "application/dns-message") : Results.BadRequest();
    }
}
