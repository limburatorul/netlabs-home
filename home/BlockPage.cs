using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace NetLabsHome;

/// <summary>
/// The page for blocked names (the fourth way to answer them, DnsOptions.BlockMode 3): a blocked name is answered with
/// this server's address, and a browser opening it gets this page on port 80, or on 443 with a certificate made here
/// for that one name (self-signed, never a CA, kept in memory only: the browser warns first). The page says why, and
/// asks for the name as /ask does. Let's Encrypt's check keeps port 80; on 443, the page over HTTPS and DNS over HTTPS
/// keep their own names and certificate: whichever of them holds a port routes the other names here (Gate, Tls).
/// </summary>
public sealed class BlockPage
{
    public const int Mode = 3;
    /// <summary>The page's own files and its request, under the blocked name: same origin, so no request goes across sites.</summary>
    const string Prefix = "/.netlabs-home/";

    static int PortOf(string variable, int otherwise) => int.TryParse(Environment.GetEnvironmentVariable(variable), out int p) && p is > 0 and < 65536 ? p : otherwise;
    /// <summary>80 and 443; other ports only for the checks (check.py), which can't open those.</summary>
    public static readonly int HttpPort = PortOf("NETLABS_HOME_PAGE_HTTP_PORT", 80), HttpsPort = PortOf("NETLABS_HOME_PAGE_HTTPS_PORT", 443);

    /// <summary>NETLABS_HOME_ADDRESS: this server's address as the devices reach it, for Docker, where the container's own address isn't.</summary>
    static readonly IPAddress? Given = IPAddress.TryParse(Environment.GetEnvironmentVariable("NETLABS_HOME_ADDRESS"), out var given) ? given : null;
    static readonly bool Docker = Environment.GetEnvironmentVariable("NETLABS_HOME_BIND") == "any";

    /// <summary>The address to give for a blocked name asked at this one of the server's: itself, or the one given; none for a socket on every address (Docker without NETLABS_HOME_ADDRESS).</summary>
    public static IPAddress? Reachable(IPAddress local) =>
        Given ?? (local.Equals(IPAddress.Any) || local.Equals(IPAddress.IPv6Any) ? null : local.IsIPv4MappedToIPv6 ? local.MapToIPv4() : local);

    readonly Store store;
    readonly DnsFilter dns;
    readonly Lock gate = new();
    WebApplication? http, https;

    public BlockPage(Store store, DnsFilter dns)
    {
        this.store = store;
        this.dns = dns;
        dns.OptionsApplied += Apply;
    }

    public bool On => dns.Options.BlockMode == Mode;
    /// <summary>What Settings says of it: null while it is off.</summary>
    public string? State { get; private set; }
    /// <summary>The ports the interface itself listens on (Program sets them): its Kestrel routes the page there.</summary>
    public int[] Held { get; set; } = [];
    /// <summary>Let's Encrypt's check while it lasts (token, answer), answered on port 80 by whichever part holds it.</summary>
    public volatile Tuple<string, string>? Challenge;
    /// <summary>Port 80 is Net Labs Home's own now: Let's Encrypt's check is answered there, not on a listener of its own.</summary>
    public bool Holds80 => HttpPort == 80 && (http is not null || Held.Contains(80));
    /// <summary>The interface's way into the requests of /ask (Program sets it): the device, the name, a note.</summary>
    public Func<IPAddress, string, string?, IResult>? Ask;

    /// <summary>Listens on 80 and 443 while the mode is on, on those of them no other part of Net Labs Home holds; stops when it is off.</summary>
    public void Apply()
    {
        lock (gate)
        {
            bool on = On;
            var e = store.Read(c => c.Encrypted);
            bool wantHttp = on && !Held.Contains(HttpPort);
            bool wantHttps = on && !Held.Contains(HttpsPort) && !(e.Enabled && e.HttpsPort == HttpsPort);   // DNS over HTTPS has it: it routes the page
            if (!wantHttp) Stop(ref http);
            if (!wantHttps) Stop(ref https);
            if (wantHttp && http is null) http = Start(HttpPort, tls: false);
            if (wantHttps && https is null) https = Start(HttpsPort, tls: true);
            string? state = !on ? null
                : Docker && Given is null ? "In Docker, blocked names are answered with 0.0.0.0 until NETLABS_HOME_ADDRESS gives this server's address on the home network."
                : wantHttp && http is null ? "Port 80 couldn't be opened (another program holds it): blocked names get this server's address, but no page answers there."
                : wantHttps && https is null ? "Port 443 couldn't be opened (another program holds it): the page answers over http only."
                : "Blocked names are answered with this server's address, and its page answers there.";
            if (state is not null && state != State) Console.WriteLine("The page for blocked names: " + state);
            State = state;
        }
    }

    WebApplication? Start(int port, bool tls)
    {
        var b = WebApplication.CreateSlimBuilder();
        b.Logging.AddFilter("Microsoft", LogLevel.Warning);
        b.WebHost.UseKestrelHttpsConfiguration();
        b.WebHost.ConfigureKestrel(k =>
        {
            k.Limits.MaxRequestBodySize = 16 * 1024;
            k.ListenAnyIP(port, l => { if (tls) l.UseHttps(Tls(null, null)); });
        });
        var app = b.Build();
        app.Use(Gate(null));
        // this server's own name or address: its interface
        app.Run(ctx =>
        {
            string host = ctx.Request.Host.Host is { Length: > 0 } named ? named : ctx.Connection.LocalIpAddress?.ToString() ?? "localhost";
            ctx.Response.Redirect(new UriBuilder("http", host, store.WebPort, "/").Uri.ToString());
            return Task.CompletedTask;
        });
        try { app.StartAsync().GetAwaiter().GetResult(); return app; }
        catch (Exception x) when (x is IOException or SocketException or UnauthorizedAccessException)
        {
            Console.WriteLine($"The page for blocked names: port {port} couldn't be opened ({x.Message}).");
            app.DisposeAsync().AsTask().GetAwaiter().GetResult();
            return null;
        }
    }

    static void Stop(ref WebApplication? app)
    {
        if (app is null) return;
        app.StopAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
        app.DisposeAsync().AsTask().GetAwaiter().GetResult();
        app = null;
    }

    // ---------------- 443: the certificate by the name asked ----------------

    /// <summary>
    /// TLS for a port that may be 443: the own certificate (with its chain) for its names, for a connection without a
    /// name, and for everything while the mode is off or on another port; else one made here for the name asked.
    /// </summary>
    public TlsHandshakeCallbackOptions Tls(X509Certificate2? own, X509Certificate2Collection? chain)
    {
        var ours = own is null ? null : SslStreamCertificateContext.Create(own, chain, offline: true);
        return new TlsHandshakeCallbackOptions
        {
            OnConnection = c =>
            {
                string? name = c.ClientHelloInfo.ServerName;
                bool theirs = On && (c.Connection.LocalEndPoint as IPEndPoint)?.Port == HttpsPort && name is { Length: > 0 } && own?.MatchesHostname(name) != true;
                return ValueTask.FromResult(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = ours is not null && !theirs ? ours : Made(name),
                    ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11],   // as Kestrel offers them on its own
                });
            },
        };
    }

    readonly ConcurrentDictionary<string, SslStreamCertificateContext> made = new();
    static readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);   // one key for them all, never written anywhere

    /// <summary>The certificate for the name asked, made when there is none for it yet (or it ends within a day).</summary>
    SslStreamCertificateContext Made(string? asked)
    {
        string name = CertificateName(asked);
        if (made.TryGetValue(name, out var had) && had.TargetCertificate.NotAfter > DateTime.Now.AddDays(1)) return had;
        // ponytail: past 1000 names all are forgotten (and made again in a millisecond when asked)
        if (made.Count >= 1000) foreach (var old in made.Keys) if (made.TryRemove(old, out var gone)) gone.TargetCertificate.Dispose();
        var context = SslStreamCertificateContext.Create(Make(name), null, offline: true);
        made[name] = context;
        if (had is not null) had.TargetCertificate.Dispose();
        return context;
    }

    /// <summary>The name a certificate is made for: the one asked, when it is a host name; else one that is no site's.</summary>
    internal static string CertificateName(string? asked) =>
        asked?.TrimEnd('.').ToLowerInvariant() is { Length: > 0 and <= 253 } n && n.Split('.').All(l => l.Length is > 0 and <= 63 && l.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '-'))
            ? n : "blocked.invalid";

    /// <summary>A certificate for this name alone, self-signed, for 7 days, not a CA: nothing can trust it for anything but being shown the warning.</summary>
    internal static X509Certificate2 Make(string name)
    {
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(name);
        var request = new CertificateRequest(subject.Build(), Key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));   // server authentication only
        using var self = request.CreateSelfSigned(DateTimeOffset.Now.AddHours(-1), DateTimeOffset.Now.AddDays(7));
        // through PKCS#12, as EncryptedDns.Load does: Windows' TLS refuses a key that was never stored
        return X509CertificateLoader.LoadPkcs12(self.Export(X509ContentType.Pkcs12), null);
    }

    // ---------------- the requests ----------------

    /// <summary>
    /// First in every Kestrel of Net Labs Home that may hold port 80 or 443: Let's Encrypt's check on 80, then, while the
    /// mode is on, every name that isn't this server's gets the page. The rest goes on as it would.
    /// </summary>
    public Func<HttpContext, RequestDelegate, Task> Gate(X509Certificate2? own) => async (ctx, next) =>
    {
        int port = ctx.Connection.LocalPort;
        if (port == 80 && Challenge is { } check && ctx.Request.Path.Value == "/.well-known/acme-challenge/" + check.Item1)
        {
            ctx.Response.ContentType = "application/octet-stream";
            await ctx.Response.WriteAsync(check.Item2);
            return;
        }
        if (!On || (port != HttpPort && port != HttpsPort) || IsOwn(ctx.Request.Host.Host, own)) await next(ctx);
        else await Serve(ctx);
    };

    static readonly string Me = Dns.GetHostName().ToLowerInvariant();

    /// <summary>This server's own: an address, its name (with any domain after it), its Let's Encrypt name, a name of its certificate.</summary>
    bool IsOwn(string host, X509Certificate2? own)
    {
        host = host.TrimEnd('.').ToLowerInvariant();
        return host.Length == 0 || host == "localhost" || IPAddress.TryParse(host.Trim('[', ']'), out _) || host == Me || host.StartsWith(Me + ".", StringComparison.Ordinal)
            || host == store.Read(c => c.Acme.Domain) || own?.MatchesHostname(host) == true;
    }

    // Asking: five a minute per address, as /ask is
    static readonly PartitionedRateLimiter<string> Tries = PartitionedRateLimiter.Create<string, string>(who =>
        RateLimitPartition.GetFixedWindowLimiter(who, _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));

    static readonly Dictionary<string, (string Type, byte[] Body)> Files = new[] { ("blocked.html", "text/html; charset=utf-8"), ("blocked.js", "text/javascript; charset=utf-8"),
        ("lang.js", "text/javascript; charset=utf-8"), ("app.css", "text/css; charset=utf-8"), ("icon.svg", "image/svg+xml") }.ToDictionary(f => f.Item1, f =>
    {
        using var s = typeof(BlockPage).Assembly.GetManifestResourceStream("www/" + f.Item1) ?? throw new InvalidOperationException($"www/{f.Item1} is not in the build");
        using var m = new MemoryStream();
        s.CopyTo(m);
        return (f.Item2, m.ToArray());
    });
    static readonly string Template = System.Text.Encoding.UTF8.GetString(Files["blocked.html"].Body);

    async Task Serve(HttpContext ctx)
    {
        var who = ctx.Connection.RemoteIpAddress is { } r ? (r.IsIPv4MappedToIPv6 ? r.MapToIPv4() : r) : IPAddress.None;
        var response = ctx.Response;
        if (!store.Allows(who)) { response.StatusCode = StatusCodes.Status403Forbidden; return; }   // the home network only, as the interface
        var h = response.Headers;
        h.XContentTypeOptions = "nosniff";
        h.XFrameOptions = "DENY";
        h["Referrer-Policy"] = "no-referrer";
        h.ContentSecurityPolicy = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
        h.CacheControl = "no-store";
        string name = ctx.Request.Host.Host.TrimEnd('.').ToLowerInvariant();
        string path = ctx.Request.Path.Value ?? "/";
        if (path.StartsWith(Prefix, StringComparison.Ordinal))
        {
            string file = path[Prefix.Length..];
            if (file == "ask" && HttpMethods.IsPost(ctx.Request.Method)) await Asked(ctx, who, name);
            else if (Files.TryGetValue(file, out var f) && file != "blocked.html") { response.ContentType = f.Type; await response.Body.WriteAsync(f.Body); }
            else if (file.StartsWith("lang/", StringComparison.Ordinal) && typeof(BlockPage).Assembly.GetManifestResourceStream("www/" + file) is { } s)
            {
                await using (s) { response.ContentType = "application/json; charset=utf-8"; await s.CopyToAsync(response.Body); }
            }
            else response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        // Why: as the log has it for this device's last block of the name, else as the filter would decide now.
        string reason = dns.Server.Log().FirstOrDefault(e => e.IsBlocked && e.Name == name && who.Equals(e.Client))?.BlockedBy ?? dns.Check(name, who).Why;
        var at = Reachable(ctx.Connection.LocalIpAddress ?? IPAddress.Loopback) ?? IPAddress.Loopback;
        at = new IPAddress(at.GetAddressBytes());   // without an IPv6 scope
        string server = $"http://{(at.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{at}]" : at.ToString())}:{store.WebPort}/";
        static string E(string s) => WebUtility.HtmlEncode(s);
        response.ContentType = Files["blocked.html"].Type;
        await response.WriteAsync(Template.Replace("{{name}}", E(name)).Replace("{{reason}}", E(reason)).Replace("{{server}}", E(server))
            .Replace("{{device}}", E(dns.NameOf(who.ToString()) ?? who.ToString())));
    }

    /// <summary>The page's "Ask to unblock": for the name it is under, as /api/v1/ask is asked, with its header against requests from other sites.</summary>
    async Task Asked(HttpContext ctx, IPAddress who, string name)
    {
        if (ctx.Request.Headers["X-Requested-With"] != "netlabs-home" || Ask is null) { ctx.Response.StatusCode = StatusCodes.Status403Forbidden; return; }
        using var lease = Tries.AttemptAcquire(who.ToString());
        if (!lease.IsAcquired) { ctx.Response.StatusCode = StatusCodes.Status429TooManyRequests; return; }
        if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit) limit.MaxRequestBodySize = 4096;
        AskBody? body;
        try { body = await ctx.Request.ReadFromJsonAsync<AskBody>(); }
        catch (Exception x) when (x is JsonException or InvalidOperationException or BadHttpRequestException) { ctx.Response.StatusCode = StatusCodes.Status400BadRequest; return; }
        await Ask(who, name, body?.Note).ExecuteAsync(ctx);
    }

    sealed record AskBody(string? Note);
}
