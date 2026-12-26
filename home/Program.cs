using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.RateLimiting;
using NetLabs;
using NetLabsHome;

// Net Labs Home: the web interface and its API, on one port (3000 unless set), for the home network only.
// --version prints the version; --selftest checks the logic that needs no network; --health asks the running server whether its page and its DNS answer (the Docker
// image has no shell); "up" updates to the newest version, the way this copy was installed (Up.cs).
// ASP.NET watches the folder it starts in, and all below it, for an appsettings.json nothing here uses. For a service on
// Linux that folder is /: 49,560 folders walked before the page and the DNS answered, over a minute (measured).
Environment.SetEnvironmentVariable("DOTNET_hostBuilder__reloadConfigOnChange", "false");
Upstream.Recursor = Recursive.Ask;   // "recursive" is an upstream server here
string version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.0.0";
if (args.Contains("--version")) { Console.WriteLine(version); return 0; }
if (args.Contains("--selftest")) return SelfTest.Run();
if (args is ["up", ..]) return Up.Run(version);

var store = Store.Load();
if (args.Contains("--health"))
{
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
    try { if (!(await http.GetAsync($"http://127.0.0.1:{store.WebPort}/api/v1/ping")).IsSuccessStatusCode) return 1; }
    catch (Exception x) when (x is HttpRequestException or TaskCanceledException) { return 1; }
    // Firefox's canary is answered by the filter itself ("no such name"), so this needs no upstream.
    using var udp = new System.Net.Sockets.UdpClient();
    udp.Client.ReceiveTimeout = 3000;
    var q = DnsPacket.Query("use-application-dns.net", DnsPacket.A);
    try
    {
        udp.Send(q, new IPEndPoint(IPAddress.Loopback, DnsFilter.Port));
        IPEndPoint? from = null;
        var a = udp.Receive(ref from);
        return a.Length >= 4 && a[0] == q[0] && a[1] == q[1] && (a[3] & 0x0F) == DnsPacket.NxDomain ? 0 : 1;
    }
    catch (System.Net.Sockets.SocketException) { return 1; }
}

// NETLABS_HOME_PASSWORD_FILE (HomeDroid's module writes one): the first password, taken only while none is set;
// once one is set, the file is not read again, so a password changed on the page stays.
if (store.NeedsSetup && Environment.GetEnvironmentVariable("NETLABS_HOME_PASSWORD_FILE") is { Length: > 0 } passwordFile && File.Exists(passwordFile))
{
    string first = File.ReadAllText(passwordFile).Trim();
    if (first.Length >= 8) store.SetPassword(first);
    else Console.WriteLine($"{passwordFile} holds no password of 8 characters or more: setup stays open on the page.");
}

// Setup is open until a password is set: the first to open the page from the home network sets it (as AdGuard Home
// and Pi-hole do). Nothing but the home network reaches the page at all.
var builder = WebApplication.CreateSlimBuilder(args);
// The page over HTTPS too, when a port is set for it and Encrypted DNS's certificate reads (set in Settings; read here, at the start).
System.Security.Cryptography.X509Certificates.X509Certificate2? pageCertificate = null;
System.Security.Cryptography.X509Certificates.X509Certificate2Collection? pageChain = null;
if (store.Config.HttpsPort is > 0 and < 65536 && store.Config.HttpsPort != store.WebPort)
    try { (pageCertificate, pageChain) = EncryptedDns.Load(store.Config.Encrypted); }
    catch (Exception x) when (x is System.Security.Cryptography.CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
    { Console.WriteLine("The page over HTTPS is off: the certificate of Encrypted DNS doesn't read (" + x.Message + ")."); }
builder.WebHost.UseKestrelHttpsConfiguration();
builder.WebHost.ConfigureKestrel(k =>
{
    k.ListenAnyIP(store.WebPort);
    // on 443, the names that aren't this server's get the page for blocked names, with a certificate of their own
    if (pageCertificate is not null)
        k.ListenAnyIP(store.Config.HttpsPort, l => l.UseHttps(k.ApplicationServices.GetRequiredService<BlockPage>().Tls(pageCertificate, pageChain)));
});
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    // Passwords: five tries a minute per address.
    o.AddPolicy("tries", ctx => RateLimitPartition.GetFixedWindowLimiter(ctx.Connection.RemoteIpAddress?.ToString() ?? "",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
});
// The log is for what Net Labs Home says itself (where its interface is, what went wrong), not a line for every request.
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
builder.Services.AddSingleton(store);
builder.Services.AddSingleton<DnsFilter>();
builder.Services.AddSingleton<EncryptedDns>();
builder.Services.AddSingleton<Dhcp>();
builder.Services.AddSingleton<Acme>();
builder.Services.AddSingleton<BlockPage>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<DnsFilter>());
var app = builder.Build();
var dns = app.Services.GetRequiredService<DnsFilter>();
var page = app.Services.GetRequiredService<BlockPage>();
page.Held = [store.WebPort, pageCertificate is not null ? store.Config.HttpsPort : 0];
var encrypted = app.Services.GetRequiredService<EncryptedDns>();
var dhcp = app.Services.GetRequiredService<Dhcp>();
var acme = app.Services.GetRequiredService<Acme>();
// a certificate of Let's Encrypt's: looked at a minute after the start, then twice a day; renewed when 30 days are left
using var renewal = new Timer(_ => _ = acme.Renew(), null, TimeSpan.FromMinutes(1), TimeSpan.FromHours(12));
dns.DhcpName = dhcp.HostOf;
dns.DhcpMac = dhcp.MacOf;
var started = DateTime.UtcNow;
// Signed-in browsers: the SHA-256 of each cookie's token → when it ends. Kept in sessions.json, so a restart or an
// update doesn't sign everyone out; a copy of that file signs nobody in, since the tokens themselves aren't in it.
string sessionsFile = Path.Combine(Store.Folder, "sessions.json");
var sessions = new ConcurrentDictionary<string, DateTime>(ReadSessions(sessionsFile));
var renewed = new ConcurrentDictionary<string, DateTime>();   // when an "always" browser's cookie was last given again
const string Cookie = "nlh", CsrfHeader = "X-Requested-With", CsrfValue = "netlabs-home";

app.Lifetime.ApplicationStarted.Register(() =>
{
    Console.WriteLine($"Net Labs Home {version}: the interface is on port {store.WebPort}; data in {Store.Folder}");
    if (store.NeedsSetup)
        Console.WriteLine($"Not set up yet. Open http://<this server's address>:{store.WebPort}/ and set its password.");
    foreach (string left in Directory.GetFiles(Store.Folder, DnsFilter.BackupWork + "*")) File.Delete(left);
    foreach (string left in Directory.GetDirectories(Store.Folder, DnsFilter.BackupWork + "*")) Directory.Delete(left, recursive: true);
    encrypted.Apply();
    _ = dhcp.Apply();
});

// When the interface's own port is 80 or 443: Let's Encrypt's check, and the page for the names blocked (it checks the network itself).
app.Use(page.Gate(pageCertificate));
// Every request: only the home network, and the headers that keep the page from being framed or sniffed.
app.Use(async (ctx, next) =>
{
    if (!store.Allows(ctx.Connection.RemoteIpAddress)) { ctx.Response.StatusCode = StatusCodes.Status403Forbidden; return; }
    var h = ctx.Response.Headers;
    h.XContentTypeOptions = "nosniff";
    h.XFrameOptions = "DENY";
    h["Referrer-Policy"] = "no-referrer";
    h.ContentSecurityPolicy = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
    await next();
});
app.UseRateLimiter();

// The API: signed in by the cookie (the interface) or by a key (Net Labs). A cookie's changes also need the header a
// page of another site can't send without the server's leave (CORS, never given): no cross-site request forgery.
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path;
    if (!path.StartsWithSegments("/api")) { await next(); return; }
    // /ask is for any device at home, signed in or not: what was blocked for it, and a way to ask for it
    // /scripts/mine too: the styles and scripts for the asking device's browser, which has no key
    bool open = path == "/api/v1/ping" || path == "/api/v1/setup" || path == "/api/v1/login" || path == "/api/v1/ask" || path == "/api/v1/scripts/mine";
    bool byKey = ctx.Request.Headers.Authorization.ToString() is { } auth && auth.StartsWith("Bearer ", StringComparison.Ordinal)
                 && store.CheckKey(auth[7..].Trim());
    string? session = byKey ? null : ctx.Request.Cookies[Cookie] is { } t ? TokenKey(t) : null;
    DateTime ends = default;
    bool byCookie = session is not null && sessions.TryGetValue(session, out ends) && ends > DateTime.UtcNow;
    // Signed in for always: browsers keep a cookie 400 days at most (Chrome), so it is given again once a day of use.
    if (byCookie && ends == DateTime.MaxValue && (!renewed.TryGetValue(session!, out var last) || DateTime.UtcNow - last > TimeSpan.FromDays(1)))
    {
        renewed[session!] = DateTime.UtcNow;
        GiveCookie(ctx, ctx.Request.Cookies[Cookie]!, TimeSpan.FromDays(400));
    }
    if (!open && !byKey && !byCookie) { ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return; }
    if (!byKey && !HttpMethods.IsGet(ctx.Request.Method) && ctx.Request.Headers[CsrfHeader] != CsrfValue)
    {
        ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }
    await next();
});

// ---------------- the interface: its files, inside the binary ----------------

var files = new Dictionary<string, (string Type, byte[] Body)>();
foreach (var (name, type) in new[] { ("index.html", "text/html; charset=utf-8"), ("app.css", "text/css; charset=utf-8"), ("app.js", "text/javascript; charset=utf-8"), ("icon.svg", "image/svg+xml"), ("icons.json", "application/json"), ("ask.html", "text/html; charset=utf-8"), ("ask.js", "text/javascript; charset=utf-8"), ("lang.js", "text/javascript; charset=utf-8") })
{
    using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("www/" + name) ?? throw new InvalidOperationException($"www/{name} is not in the build");
    using var m = new MemoryStream();
    s.CopyTo(m);
    files[name] = (type, m.ToArray());
}
IResult Served(string name) => Results.Bytes(files[name].Body, files[name].Type);
app.MapGet("/", () => Served("index.html"));
app.MapGet("/ask", () => Served("ask.html"));
// the pages' languages (lang.js picks one), from inside the binary as the pages are
app.MapGet("/lang/{code}.json", (string code) =>
    Assembly.GetExecutingAssembly().GetManifestResourceStream($"www/lang/{code}.json") is { } s ? Results.Stream(s, "application/json; charset=utf-8") : Results.NotFound());
app.MapGet("/{name}", (string name) => files.ContainsKey(name) && name != "index.html" && name != "ask.html" ? Served(name) : Results.NotFound());

// ---------------- the API, version 1 ----------------

var api = app.MapGroup("/api/v1");
api.MapGet("/ping", () => Results.Ok(new { ok = true }));

api.MapGet("/setup", () => Results.Ok(new { needsSetup = store.NeedsSetup, version, twoStep = store.Config.TotpSecret is not null }));

api.MapPost("/setup", (HttpContext ctx, SetupRequest r) =>
{
    if (!store.NeedsSetup) return Results.Conflict(new { error = "Net Labs Home is set up already: sign in." });
    if (r.Password is not { Length: >= 8 }) return Results.BadRequest(new { error = "Choose a password of 8 characters or more." });
    store.SetPassword(r.Password);
    SignIn(ctx);
    return Results.Ok(new { ok = true });
}).RequireRateLimiting("tries");

api.MapPost("/login", (HttpContext ctx, LoginRequest r) =>
{
    if (store.NeedsSetup) return Results.Conflict(new { error = "Net Labs Home isn't set up yet." });
    if (r.Password is null || !store.CheckPassword(r.Password)) return Results.BadRequest(new { error = "Wrong password." });
    if (store.Config.TotpSecret is { } secret && !Store.TotpMatches(secret, r.Code)) return Results.BadRequest(new { error = "That isn't the code your authenticator app shows now." });
    SignIn(ctx);
    return Results.Ok(new { ok = true });
}).RequireRateLimiting("tries");

api.MapPost("/logout", (HttpContext ctx) =>
{
    if (ctx.Request.Cookies[Cookie] is { } t && sessions.TryRemove(TokenKey(t), out _)) SaveSessions();
    ctx.Response.Cookies.Delete(Cookie);
    return Results.Ok(new { ok = true });
});

api.MapPost("/password", (HttpContext ctx, PasswordRequest r) =>
{
    if (r.Current is null || !store.CheckPassword(r.Current)) return Results.BadRequest(new { error = "The current password is wrong." });
    if (r.New is not { Length: >= 8 }) return Results.BadRequest(new { error = "Choose a password of 8 characters or more." });
    store.SetPassword(r.New);
    sessions.Clear();   // signed out everywhere, then back in here
    SignIn(ctx);
    return Results.Ok(new { ok = true });
}).RequireRateLimiting("tries");

// The second step of signing in: a secret is made and shown once, and kept only when a code from it is typed back.
string? pendingSecret = null;
api.MapPost("/totp/start", () =>
{
    if (store.Config.TotpSecret is not null) return Results.Conflict(new { error = "The second step is on already: turn it off first, with the password." });
    pendingSecret = Store.NewTotpSecret();
    return Results.Ok(new { secret = pendingSecret, uri = $"otpauth://totp/Net%20Labs%20Home?secret={pendingSecret}&issuer=Net%20Labs%20Home" });
});
api.MapPost("/totp/confirm", (CodeRequest r) =>
{
    if (pendingSecret is null || !Store.TotpMatches(pendingSecret, r.Code)) return Results.BadRequest(new { error = "That isn't the code the app shows for this secret now." });
    string secret = pendingSecret; pendingSecret = null;
    store.Change(c => c.TotpSecret = secret);
    return Results.Ok(new { ok = true });
}).RequireRateLimiting("tries");
api.MapPost("/totp/off", (CodeRequest r) =>
{
    if (r.Password is null || !store.CheckPassword(r.Password)) return Results.BadRequest(new { error = "The password is wrong." });
    store.Change(c => c.TotpSecret = null);
    return Results.Ok(new { ok = true });
}).RequireRateLimiting("tries");

// What Pi-hole's sidebar shows of the machine: the load, the memory in use, the warmest sensor, how long it has been
// up. Read from /proc and /sys, so on Linux only (in Docker, the host's); null on Windows and macOS. A file a system
// doesn't have, or keeps from this service, leaves its value out.
static object? SystemNow()
{
    if (!OperatingSystem.IsLinux()) return null;
    static string? Read(string path) { try { return File.ReadAllText(path); } catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return null; } }
    static double? Number(string? s) => double.TryParse(s, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : null;
    var load = Read("/proc/loadavg")?.Split(' ').Take(3).Select(Number).ToArray();
    var mem = (Read("/proc/meminfo") ?? "").Split('\n').Select(l => l.Split(':')).Where(p => p.Length == 2)
        .ToDictionary(p => p[0], p => Number(p[1].Replace("kB", "").Trim()) * 1024);
    double? total = mem.GetValueOrDefault("MemTotal"), available = mem.GetValueOrDefault("MemAvailable");
    double? warmest = Directory.Exists("/sys/class/thermal")
        ? Directory.GetDirectories("/sys/class/thermal", "thermal_zone*").Select(z => Number(Read(Path.Combine(z, "temp"))?.Trim()) / 1000).Where(c => c is > 0 and < 150).Max()
        : null;
    return new
    {
        load = load is { Length: 3 } && load.All(v => v is not null) ? load : null,
        cores = Environment.ProcessorCount,
        memoryTotal = total, memoryUsed = total - available,
        temperature = warmest,
        uptime = Number(Read("/proc/uptime")?.Split(' ')[0]),
    };
}

api.MapGet("/status", () => Results.Ok(new
{
    version,
    system = SystemNow(),
    latest = dns.Latest,
    docker = Up.Docker,
    // how this copy is updated, for the notice of a newer version: the kind and, where there is one, the command
    update = new { kind = Up.How.Kind, command = Up.How.Command },
    started,
    dns = new
    {
        running = dns.Running, error = dns.Error, listening = dns.Listening.Select(a => a.ToString()),
        upstreams = dns.Server.Upstreams.Select(u => new { address = u.Text, down = u.Down }),
        total = dns.Server.Total, blocked = dns.Server.Blocked, rules = dns.RuleCount, fetching = dns.Fetching, records = dns.RecordCount,
        paused = dns.PausedUntil is { } p, pausedUntil = dns.PausedUntil is { } until && until != DateTime.MaxValue ? until : (DateTime?)null,
        cache = dns.Server.Cache is { } c ? new { entries = c.Count, hits = c.Hits, misses = c.Misses } : null,
        logDays = store.Read(c => c.LogDays),
        recursiveProblem = Recursive.Problem,
        page = page.State,
    },
}));

// For Prometheus (and Grafana behind it): scraped with a key of Settings → Keys as its bearer token.
api.MapGet("/metrics", () =>
{
    var t = new StringBuilder();
    void Metric(string name, string type, string help, params (string Labels, double Value)[] values)
    {
        t.Append($"# HELP netlabs_home_{name} {help}\n# TYPE netlabs_home_{name} {type}\n");
        foreach (var (labels, value) in values) t.Append($"netlabs_home_{name}{labels} {value.ToString(System.Globalization.CultureInfo.InvariantCulture)}\n");
    }
    static string Label(string key, string value) => $"{{{key}=\"{value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n")}\"}}";
    Metric("queries_total", "counter", "DNS queries answered since the start.", ("", dns.Server.Total));
    Metric("blocked_total", "counter", "DNS queries blocked since the start.", ("", dns.Server.Blocked));
    if (dns.Server.Cache is { } c)
    {
        Metric("cache_hits_total", "counter", "Answers given from the cache.", ("", c.Hits));
        Metric("cache_misses_total", "counter", "Queries the cache didn't have.", ("", c.Misses));
        Metric("cache_entries", "gauge", "Answers kept in the cache now.", ("", c.Count));
    }
    Metric("rules", "gauge", "Blocking rules loaded, from the lists and the custom rules.", ("", dns.RuleCount));
    Metric("paused", "gauge", "1 while blocking is paused.", ("", dns.PausedUntil is null ? 0 : 1));
    Metric("upstream_up", "gauge", "1 when the upstream server answers.", [.. dns.Server.Upstreams.Select(u => (Label("server", u.Text), u.Down ? 0.0 : 1.0))]);
    var today = dns.Extra.For(1, DateTime.Now);
    Metric("upstream_response_ms", "gauge", "Today's average answer time of each upstream server.", [.. today.Upstreams.Select(u => (Label("server", u.Address), Math.Round(u.AverageMs, 1)))]);
    Metric("devices_today", "gauge", "Devices that asked today.", ("", dns.Devices.Count(d => d.Counts.Last.Date == DateTime.Today)));
    Metric("uptime_seconds", "gauge", "Seconds since Net Labs Home started.", ("", Math.Round((DateTime.UtcNow - started).TotalSeconds)));
    return Results.Text(t.ToString(), "text/plain; version=0.0.4; charset=utf-8");
});

// The dashboard: today, or the last 7 or 30 days, as Net Labs' Dashboard shows them.
api.MapGet("/summary", (int? days) =>
{
    int period = days is 7 or 30 || (days == 90 && DnsStats.KeepDays == 90) ? days.Value : 1;
    var s = dns.Stats.Summary(period, DateTime.Now);
    var x = dns.Extra.For(period, DateTime.Now);
    static object Top(List<(string Name, int Count)> l) => l.Select(t => new { name = t.Name, count = t.Count });
    return Results.Ok(new
    {
        queries = s.Queries, blocked = s.Blocked, averageMs = Math.Round(s.AverageMs, 1),
        querySeries = s.QuerySeries, blockedSeries = s.BlockedSeries, msSeries = s.MsSeries,
        // the curves' first point and their step: by the hour for up to a week, by the day beyond
        from = DateTime.Today.AddDays(1 - period), hourly = period <= 7, keeps = DnsStats.KeepDays,
        topQueried = Top(s.TopQueried), topBlocked = Top(s.TopBlocked), byList = Top(s.ByList),
        devices = x.Devices.Select(d => new { address = d.Address, name = dns.NameOf(d.Address), count = d.Queries, blocked = d.Blocked }),
        upstreams = x.Upstreams.Select(u => new { address = u.Address, count = u.Answers, averageMs = Math.Round(u.AverageMs, 1) }),
        safeSearch = x.SafeSearch, services = x.Services, offline = x.Offline, cached = x.Cached,
    });
});

// The query log, newest first: the last 1000 from memory, then the 30 days on disk.
api.MapGet("/log", (int? limit, bool? blocked, string? search, string? client, string? since, string? before) =>
{
    // times as text: the framework's own reading takes one with an offset, as the log gives them, to UTC
    // ponytail: the server's clock time, so the hour that comes twice in autumn can lose lines at a boundary; the log kept in UTC if it matters
    DateTime from = DateTime.MinValue, until = DateTime.MaxValue;
    if ((!string.IsNullOrEmpty(since) && !DateTime.TryParse(since, CultureInfo.InvariantCulture, out from)) || (!string.IsNullOrEmpty(before) && !DateTime.TryParse(before, CultureInfo.InvariantCulture, out until)))
        return Results.BadRequest(new { error = "Give times like 2026-12-27T22:00." });
    var recent = dns.Server.Log().Select(QueryLog.Line.Of).ToList();
    var oldest = recent.Count > 0 ? recent[^1].t : DateTime.Now;
    return Results.Ok(recent.Where(e => e.t < until).Concat(QueryLog.Older(oldest < until ? oldest : until))
        .TakeWhile(e => e.t >= from)
        .Where(e => blocked != true || e.b is not null)
        .Where(e => string.IsNullOrEmpty(search) || e.n.Contains(search, StringComparison.OrdinalIgnoreCase))
        .Where(e => string.IsNullOrEmpty(client) || e.c == client)
        .Take(Math.Clamp(limit ?? 200, 1, 1000))
        .Select(e => store.Config.AnonymizeLog ? e with { c = null } : e)
        .Select(e => new { time = e.t, name = e.n, type = e.ty, blockedBy = e.b, ms = e.ms, noAnswer = e.na, cached = e.ca, local = e.l, note = e.no, client = e.c, device = dns.NameOf(e.c) })
        .ToList());
});

// How long the log is kept on disk, and the log emptied (memory and disk; the dashboard's numbers stay).
api.MapPut("/log/days", (LogDaysRequest r) =>
{
    if (!Config.LogDayChoices.Contains(r.Days)) return Results.BadRequest(new { error = "Keep the log 0, 1, 7, 30, 90, 180 or 365 days." });
    dns.SetLogDays(r.Days);
    return Results.Ok(new { ok = true });
});
api.MapDelete("/log", () => { dns.ClearLog(); return Results.Ok(new { ok = true }); });

// The devices that asked since the start, with their names: given here, else their names on the network.
api.MapGet("/clients", () =>
{
    var seen = dns.KnownDevices();
    var active = dns.Devices.Where(d => d.Counts.Queries > 0).OrderByDescending(d => d.Counts.Queries).Select(d =>
    {
        string? mac = dns.MacOf(d.Address);
        var k = seen.FirstOrDefault(x => x.Mac is not null ? x.Mac == mac : x.Address == d.Address.ToString());
        return new { address = d.Address.ToString(), name = dns.NameOf(d.Address.ToString()), host = d.Counts.Host, queries = d.Counts.Queries, blocked = d.Counts.Blocked,
            last = (DateTime?)d.Counts.Last, first = k?.First, mac, profile = dns.ProfileOf(d.Address), here = true };
    }).ToList();
    // and those seen before that haven't asked since this start
    var away = seen.Where(k => active.All(a => a.address != k.Address && (k.Mac is null || a.mac != k.Mac))).OrderByDescending(k => k.Last).Take(500).Select(k =>
        new { address = k.Address, name = dns.NameOf(k.Address), host = (string?)null, queries = 0L, blocked = 0L, last = (DateTime?)k.Last, first = (DateTime?)k.First, mac = k.Mac,
            profile = IPAddress.TryParse(k.Address, out var a) ? dns.ProfileOf(a) : null, here = false });
    return Results.Ok(active.Concat(away));
});

// Blocked services, safe search and hours: the home's, and each profile's in its place for the devices in it.
api.MapGet("/services", () => Results.Ok(Services.All.GroupBy(s => s.Group).Select(g => new
{
    name = g.Key, services = g.Select(s => new { id = s.Id, name = s.Name, domains = g.Key == Services.OwnGroup ? s.Domains : null }),
})));
api.MapGet("/lists/ready", () => Results.Ok(Categories.Ready.Select(l => new { name = l.Name, source = l.Source })));
// What a profile (none: the home) has used today of its daily limits, in minutes by service.
api.MapGet("/usage", (string? profile) => Results.Ok(dns.Usage.Of(profile ?? "home", DateTime.Now)));

// Where word is sent. The mail password is never given back.
api.MapGet("/notify", () =>
{
    var n = store.Read(c => c.Notify);
    return Results.Ok(new { webhook = n.Webhook, smtpHost = n.SmtpHost, smtpPort = n.SmtpPort, smtpUser = n.SmtpUser, passwordSet = n.SmtpPassword.Length > 0, from = n.From, to = n.To,
        newDevices = n.NewDevices, requests = n.Requests, digest = n.Digest, quarantine = n.Quarantine, lastError = dns.Notifier.LastError });
});
api.MapPut("/notify", (NotifyRequest r) =>
{
    var had = store.Read(c => c.Notify);
    var n = new NotifySettings
    {
        Webhook = r.Webhook?.Trim() ?? "", SmtpHost = r.SmtpHost?.Trim() ?? "", SmtpPort = r.SmtpPort ?? 587, SmtpUser = r.SmtpUser?.Trim() ?? "",
        SmtpPassword = string.IsNullOrEmpty(r.SmtpPassword) ? had.SmtpPassword : r.SmtpPassword,   // an empty password keeps the one there
        From = r.From?.Trim() ?? "", To = r.To?.Trim() ?? "", NewDevices = r.NewDevices, Requests = r.Requests, Digest = r.Digest,
        Quarantine = string.IsNullOrEmpty(r.Quarantine) ? null : r.Quarantine, LastDigest = had.LastDigest,
    };
    if (n.Problem() is { } problem) return Results.BadRequest(new { error = problem });
    if (n.Quarantine is not null && store.Read(c => c.Profiles.All(p => p.Id != n.Quarantine))) return Results.BadRequest(new { error = "No such profile." });
    store.Change(c => c.Notify = n);
    return Results.Ok(new { ok = true });
});
api.MapPost("/notify/test", async () =>
{
    if (!store.Read(c => c.Notify.Any)) return Results.BadRequest(new { error = "Give a web address or a mail server first, and save." });
    return await dns.Notifier.Send("Net Labs Home: a test", "This is what word from Net Labs Home looks like.\n\n" + dns.DigestText(DateTime.Now)) is { } failed
        ? Results.BadRequest(new { error = failed }) : Results.Ok(new { ok = true });
});

// A device asking for something to be opened. /ask is open to any device at home: it sees only what was blocked for
// its own address in the last half hour, and can ask only for one of those names.
var requests = new List<UnblockRequest>();
List<QueryEntry> BlockedFor(IPAddress who) => dns.Server.Log().Where(e => e.IsBlocked && who.Equals(e.Client) && e.Time > DateTime.Now.AddMinutes(-30))
    .GroupBy(e => e.Name).Select(g => g.First()).Take(15).ToList();
static IPAddress Caller(HttpContext ctx) => ctx.Connection.RemoteIpAddress is { } a ? (a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a) : IPAddress.None;
api.MapGet("/ask", (HttpContext ctx) =>
{
    var who = Caller(ctx);
    List<string> asked;
    lock (requests) asked = requests.Where(r => r.Address == who.ToString()).Select(r => r.Name).ToList();
    return Results.Ok(new { device = dns.NameOf(who.ToString()) ?? who.ToString(), blocked = BlockedFor(who).Select(e => new { name = e.Name, reason = e.BlockedBy, asked = asked.Contains(e.Name) }) });
});
// The request itself, from /ask and from the page for blocked names (which adds a note of up to 200 characters).
IResult AskFor(IPAddress who, string? name, string? note)
{
    if (BlockedFor(who).FirstOrDefault(e => e.Name == name) is not { } entry) return Results.BadRequest(new { error = "That name wasn't blocked for this device in the last half hour." });
    note = string.Concat((note ?? "").Trim().Take(200).Select(c => char.IsControl(c) ? ' ' : c));
    UnblockRequest? made = null;
    lock (requests)
    {
        if (requests.Any(q => q.Address == who.ToString() && q.Name == entry.Name)) return Results.Ok(new { ok = true });
        if (requests.Count >= 100) requests.RemoveAt(0);
        requests.Add(made = new(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6)), DateTime.Now, who.ToString(), entry.Name, entry.BlockedBy ?? "", note.Length > 0 ? note : null));
    }
    if (store.Read(c => c.Notify.Requests && c.Notify.Any))
        _ = dns.Notifier.Send("Net Labs Home: a request", $"{dns.NameOf(made.Address) ?? made.Address} asks for {made.Name} ({made.Reason}).{(made.Note is { } n ? $" \"{n}\"" : "")} Answer on the Dashboard.");
    return Results.Ok(new { ok = true });
}
api.MapPost("/ask", (HttpContext ctx, AskRequest r) => AskFor(Caller(ctx), r.Name, r.Note)).RequireRateLimiting("tries");
page.Ask = AskFor;
api.MapGet("/requests", () =>
{
    lock (requests) return Results.Ok(requests.Select(r => new { id = r.Id, time = r.Time, address = r.Address, device = dns.NameOf(r.Address), name = r.Name, reason = r.Reason,
        note = r.Note, opens = Opens(r.Reason) }).ToList());
});
// Yes: what a policy blocks (a service, a category, a limit, the hours) is lifted for that device's profile for half
// an hour; what a list or a protection blocks gets an allow rule, for every device.
api.MapPost("/requests/{id}/approve", async (string id) =>
{
    UnblockRequest? r;
    lock (requests) { r = requests.FirstOrDefault(q => q.Id == id); if (r is not null) requests.Remove(r); }
    if (r is null) return Results.NotFound();
    if (Opens(r.Reason) == "lift") dns.Lift(IPAddress.TryParse(r.Address, out var a) ? dns.ProfileOf(a) : null, DateTime.Now.AddMinutes(30));
    else
    {
        string rule = $"@@||{r.Name}^";
        store.Change(c => { if (!c.CustomRules.Split('\n').Select(l => l.Trim()).Contains(rule)) c.CustomRules = (c.CustomRules.TrimEnd() + "\n" + rule).Trim(); });
        await dns.Rebuild();
    }
    return Results.Ok(new { ok = true });
});
api.MapDelete("/requests/{id}", (string id) => { lock (requests) return requests.RemoveAll(q => q.Id == id) > 0 ? Results.Ok(new { ok = true }) : Results.NotFound(); });

api.MapGet("/categories", () => Results.Ok(Categories.All.Select(c => new { id = c.Id, name = c.Name })));
api.MapPost("/services", (ServiceRequest r) =>
{
    string name = r.Name?.Trim() ?? "";
    if (name.Length is 0 or > 60 || name.Any(char.IsControl)) return Results.BadRequest(new { error = "Give the service a name of up to 60 characters." });
    if (r.Domains is not { Length: <= 20_000 }) return Results.BadRequest(new { error = "Give the service's domains." });
    return dns.AddService(name, r.Domains) is { } problem ? Results.BadRequest(new { error = problem }) : Results.Ok(new { ok = true });
});
api.MapDelete("/services/{id}", (string id) => dns.RemoveService(id) ? Results.Ok(new { ok = true }) : Results.NotFound());

api.MapGet("/profiles", () => Results.Ok(store.Read(c => new
{
    home = c.Home,
    profiles = c.Profiles.Select(p => new { id = p.Id, name = p.Name, policy = p.Policy, devices = c.Devices.Where(d => d.Value == p.Id).Select(d => d.Key).ToList() }).ToList(),
})));
api.MapPost("/profiles", (KeyRequest r) =>
{
    string name = r.Name?.Trim() ?? "";
    if (name.Length is 0 or > 60 || name.Any(char.IsControl)) return Results.BadRequest(new { error = "Give the profile a name of up to 60 characters, like Kids." });
    return dns.AddProfile(name) is { } id ? Results.Ok(new { id }) : Results.BadRequest(new { error = "Up to 50 profiles." });
});
api.MapPut("/profiles/{id}", (string id, KeyRequest r) =>
{
    string name = r.Name?.Trim() ?? "";
    if (name.Length is 0 or > 60 || name.Any(char.IsControl)) return Results.BadRequest(new { error = "A name of up to 60 characters." });
    return dns.RenameProfile(id, name) ? Results.Ok(new { ok = true }) : Results.NotFound();
});
api.MapDelete("/profiles/{id}", (string id) => dns.RemoveProfile(id) ? Results.Ok(new { ok = true }) : Results.NotFound());
api.MapPut("/policy", (PolicyRequest r) =>
    r.Policy is null ? Results.BadRequest(new { error = "No settings given." })
    : dns.SetPolicy(r.Profile, r.Policy) is { } problem ? Results.BadRequest(new { error = problem }) : Results.Ok(new { ok = true }));
// "Half an hour more": the blocked services and the hours without internet lifted for some minutes; none puts them back.
api.MapPost("/policy/lift", (LiftRequest r) =>
    r.Minutes is < 1 or > 1440 ? Results.BadRequest(new { error = "Lift them for 1 to 1440 minutes." })
    : dns.Lift(r.Profile, r.Minutes is { } m ? DateTime.Now.AddMinutes(m) : null) ? Results.Ok(new { ok = true }) : Results.NotFound());
// A device put in a profile, or back with the home: given by its address, or by the key it is kept under.
api.MapPut("/clients/profile", (DeviceProfile r) =>
    r.Device is not { Length: > 0 and <= 45 } || r.Device.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or ':')) ? Results.BadRequest(new { error = "No such device." })
    : dns.Assign(r.Device, r.Profile) ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = "No such profile." }));

// What this filter would do with a name, for the home or for one device: the answer and why.
api.MapGet("/check", (string? name, string? device) =>
{
    string n = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
    if (n.Length is 0 or > 253 || n.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))) return Results.BadRequest(new { error = "Give a name like example.com." });
    IPAddress? from = null;
    if (!string.IsNullOrEmpty(device) && !IPAddress.TryParse(device, out from)) return Results.BadRequest(new { error = "No such device." });
    var (blocked, why) = dns.Check(n, from);
    return Results.Ok(new { name = n, blocked, why });
});

// How the filter asks and answers, and its own protections.
api.MapGet("/options", () => Results.Ok(dns.Options));
api.MapPut("/options", (DnsOptions o) => dns.SetOptions(o) is { } problem ? Results.BadRequest(new { error = problem }) : Results.Ok(new { ok = true }));

// Names asked of another server: the home's own, of the router.
api.MapGet("/forwards", () => Results.Ok(new { text = store.Read(c => c.Forwards) }));
api.MapPut("/forwards", (RulesRequest r) =>
    r.Text is null || r.Text.Length > 10_000 ? Results.BadRequest(new { error = "Text of up to 10 KB." })
    : dns.SetForwards(r.Text) is { } problem ? Results.BadRequest(new { error = problem }) : Results.Ok(new { ok = true }));

api.MapPut("/clients/name", (DeviceName r) =>
{
    if (!IPAddress.TryParse(r.Address, out var a)) return Results.BadRequest(new { error = "No such device." });
    if (r.Name is { Length: > 60 } || r.Name?.Any(char.IsControl) == true) return Results.BadRequest(new { error = "A name of up to 60 characters." });
    dns.Name(a.ToString(), r.Name);
    return Results.Ok(new { ok = true });
});

// Blocking paused for some minutes, or until resumed; the bypass protection and local records stay on.
api.MapPost("/pause", (PauseRequest r) =>
{
    if (r.Minutes is < 1 or > 1440) return Results.BadRequest(new { error = "Pause for 1 to 1440 minutes, or until resumed." });
    dns.Pause(r.Minutes is { } m ? DateTime.Now.AddMinutes(m) : DateTime.MaxValue);
    return Results.Ok(new { ok = true });
});
api.MapPost("/resume", () => { dns.Resume(); return Results.Ok(new { ok = true }); });

// Local records: names this filter answers itself, hosts-file style.
api.MapGet("/records", () => Results.Ok(new { text = store.Read(c => c.LocalRecords), names = dns.RecordCount }));
api.MapPut("/records", (RulesRequest r) =>
    r.Text is null || r.Text.Length > 100_000 ? Results.BadRequest(new { error = "Local records are text of up to 100 KB." })
    : dns.SetRecords(r.Text) is { } problem ? Results.BadRequest(new { error = problem })
    : Results.Ok(new { ok = true, names = dns.RecordCount }));

// Filter lists and custom rules.
api.MapGet("/lists", () => Results.Ok(store.Read(c => new
{
    lists = c.Lists.Select(l => new { name = l.Name, source = l.Source, enabled = l.Enabled, rules = l.Rules, updated = l.Updated, error = l.Error, profilesOnly = c.ProfileLists.Contains(l.Source) }).ToList(),
    customRules = c.CustomRules,
    fetching = dns.Fetching,
})));

api.MapPost("/lists", async (ListsRequest r) =>
{
    if (r.Sources is not { Length: > 0 and <= 200 }) return Results.BadRequest(new { error = "Give from 1 to 200 list addresses." });
    if (await dns.Add(r.Sources) is not { } done) return Results.Conflict(new { error = "Lists are being downloaded already: try again when that is done." });
    return Results.Ok(new { added = done.Added, problems = done.Problems });
});

api.MapPost("/lists/update", async () => await dns.Refresh(onlyOld: false)
    ? Results.Ok(new { ok = true }) : Results.Conflict(new { error = "Lists are being downloaded already." }));

api.MapPut("/lists/enabled", async (ListSwitch r) =>
{
    bool found = false, wasNever = false;
    store.Change(c =>
    {
        if (c.Lists.FirstOrDefault(l => l.Source == r.Source) is not { } l) return;
        found = true; l.Enabled = r.Enabled; wasNever = r.Enabled && l.Updated is null;
    });
    if (!found) return Results.NotFound(new { error = "No such list." });
    if (wasNever) _ = dns.Refresh(onlyOld: true); else await dns.Rebuild();
    return Results.Ok(new { ok = true });
});

api.MapPut("/lists/scope", async (ListScope r) => await dns.SetListScope(r.Source, r.ProfilesOnly) ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = "No such list." }));

// Who may ask, and what is kept: networks allowed besides the home's, devices that get no answer, the numbers' days,
// the log without addresses.
// How long a browser stays signed in (0: always). Shorter than before: browsers signed in already end sooner too.
api.MapPut("/session", (HttpContext ctx, SessionRequest r) =>
{
    if (r.Days is not (0 or 1 or 7 or 30 or 365)) return Results.BadRequest(new { error = "1, 7, 30 or 365 days, or 0 for always." });
    store.Change(c => c.SessionDays = r.Days);
    var length = SessionLength();
    if (r.Days > 0)
        foreach (var (key, ends) in sessions)
            if (ends > DateTime.UtcNow + length) sessions[key] = DateTime.UtcNow + length;
    // this browser's own session takes the new length at once
    if (ctx.Request.Cookies[Cookie] is { } t && sessions.ContainsKey(TokenKey(t)))
    {
        sessions[TokenKey(t)] = r.Days == 0 ? DateTime.MaxValue : DateTime.UtcNow + length;
        GiveCookie(ctx, t, length);
    }
    SaveSessions();
    return Results.Ok(new { ok = true });
});

api.MapGet("/access", () => Results.Ok(store.Read(c => new { allowed = string.Join('\n', c.AllowedNetworks), blocked = string.Join('\n', c.BlockedClients), statsDays = c.StatsDays, anonymize = c.AnonymizeLog, sessionDays = c.SessionDays,
    httpsPort = c.HttpsPort, httpsNow = pageCertificate is not null, twoStep = c.TotpSecret is not null })));
api.MapPut("/access", (AccessRequest r) =>
{
    if (Store.Ranges(r.Allowed ?? "") is not { } allowed || Store.Ranges(r.Blocked ?? "") is not { } blocked)
        return Results.BadRequest(new { error = "Addresses or ranges, one per line, like 192.168.1.50 or 203.0.113.0/24; up to 200." });
    if (allowed.Any(a => !a.Contains('/'))) return Results.BadRequest(new { error = "A network allowed is a range, like 203.0.113.0/24." });
    if (r.StatsDays is not (30 or 90)) return Results.BadRequest(new { error = "The numbers are kept 30 or 90 days." });
    if (r.HttpsPort is < 0 or > 65535 || (r.HttpsPort > 0 && (r.HttpsPort == store.WebPort || r.HttpsPort == DnsFilter.Port))) return Results.BadRequest(new { error = "The HTTPS port is a free port from 1 to 65535, or 0 for none." });
    store.Change(c => { c.AllowedNetworks = allowed; c.BlockedClients = blocked; c.HttpsPort = r.HttpsPort; });
    dns.SetKeeping(r.StatsDays, r.Anonymize);
    return Results.Ok(new { ok = true });
});

api.MapDelete("/lists", async (string source) =>
{
    bool found = false;
    store.Change(c => found = c.Lists.RemoveAll(l => l.Source == source) > 0);
    if (!found) return Results.NotFound(new { error = "No such list." });
    FilterLists.Forget(source);
    await dns.Rebuild();
    return Results.Ok(new { ok = true });
});

api.MapPut("/rules", async (RulesRequest r) =>
{
    if (r.Text is null || r.Text.Length > 1_000_000) return Results.BadRequest(new { error = "The custom rules are text of up to 1 MB." });
    store.Change(c => c.CustomRules = r.Text);
    await dns.Rebuild();
    return Results.Ok(new { ok = true, rules = dns.RuleCount });
});

// The upstream servers, in order: plain addresses, tls:// or https://.
api.MapPut("/upstreams", (UpstreamsRequest r) =>
    r.Servers is not { Length: > 0 and <= 8 } || r.Servers.Any(s => s is null || s.Length > 300)
        ? Results.BadRequest(new { error = "Give from 1 to 8 DNS servers." })
        : dns.SetUpstreams(r.Servers) is { } problem ? Results.BadRequest(new { error = problem }) : Results.Ok(new { ok = true }));

// A backup: the settings as a file, without the password and the keys (they stay this server's). A restore puts a
// backup's settings in place of these.
// Nor the certificate's key, nor DHCP: that belongs to this server's network, and must not start on another's by a restore.
string[] NotBackedUp = [nameof(Config.PasswordHash), nameof(Config.PasswordSalt), nameof(Config.PasswordIterations), nameof(Config.ApiKeys), nameof(Config.PausedUntil), nameof(Config.WebPort), nameof(Config.Encrypted), nameof(Config.Dhcp), nameof(Config.Notify), nameof(Config.SeenDevices), nameof(Config.SeenSince), nameof(Config.TotpSecret), nameof(Config.HttpsPort), nameof(Config.Follow), nameof(Config.Acme)];
// The .zips are worked on in the data folder: the container has nowhere else to write (read_only), and the history is
// unpacked where a move puts it in place. What a power cut left of one goes at the next start.
string WorkPath() => Path.Combine(Store.Folder, DnsFilter.BackupWork + Guid.NewGuid().ToString("N"));
FileStream WorkFile() => new(WorkPath(), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1 << 16, FileOptions.DeleteOnClose);
// With the history (?history=true) it is a .zip: the settings as backup.json, and the query log, the dashboard's
// numbers and the devices seen, to move a server with its past.
api.MapGet("/backup", (bool? history) =>
{
    var node = store.Read(c => JsonSerializer.SerializeToNode(c))!.AsObject();
    foreach (var name in NotBackedUp) node.Remove(name);
    node.Insert(0, "backupOf", "Net Labs Home");
    node.Insert(1, "version", version);
    var settings = node.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    string file = $"netlabs-home-backup-{DateTime.Now:yyyy-MM-dd}";
    if (history != true) return Results.File(Encoding.UTF8.GetBytes(settings), "application/json", file + ".json");

    // a month of queries can be hundreds of MB: made in a file, not in memory, deleted once sent
    var temp = WorkFile();
    using (var zip = new ZipArchive(temp, ZipArchiveMode.Create, leaveOpen: true))
    {
        using (var w = new StreamWriter(zip.CreateEntry("backup.json").Open())) w.Write(settings);
        foreach (var (name, path) in dns.History())
        {
            FileStream from;
            // today's log is written to meanwhile: shared; a file not there (no devices yet, a day pruned) is left out
            try { from = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
            catch (IOException) { continue; }
            using (from) using (var to = zip.CreateEntry(name).Open()) from.CopyTo(to);
        }
    }
    temp.Position = 0;
    return Results.File(temp, "application/zip", file + ".zip");
});
async Task<IResult?> RestoreSettings(JsonObject? backup)
{
    if (!(backup?["backupOf"] is JsonValue v && v.TryGetValue(out string? of) && of == "Net Labs Home"))
        return Results.BadRequest(new { error = "That isn't a Net Labs Home backup." });
    Config? b;
    try { b = backup.Deserialize<Config>(); } catch (JsonException) { b = null; }
    if (b is null) return Results.BadRequest(new { error = "The backup doesn't read." });
    return await dns.Restore(b) is { } problem ? Results.BadRequest(new { error = problem }) : null;
}
api.MapPost("/restore", async (JsonObject backup) => await RestoreSettings(backup) ?? Results.Ok(new { ok = true }));
// A backup with the history, the .zip as it was downloaded: all of it unpacked and read first (nothing changes if some
// of it doesn't read), then the settings, then the history in place of this server's.
api.MapPost("/restore/history", async (HttpContext ctx) =>
{
    ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()!.MaxRequestBodySize = 8L << 30;
    using var temp = WorkFile();
    await ctx.Request.Body.CopyToAsync(temp);
    temp.Position = 0;
    ZipArchive zip;
    try { zip = new ZipArchive(temp, ZipArchiveMode.Read); }
    catch (InvalidDataException) { return Results.BadRequest(new { error = "That isn't a Net Labs Home backup." }); }
    using (zip)
    {
        string unpacked = WorkPath();
        Directory.CreateDirectory(unpacked);
        try
        {
            if (DnsFilter.UnpackHistory(zip, unpacked) is { } problem) return Results.BadRequest(new { error = problem });
            JsonObject? backup;
            try { backup = JsonNode.Parse(File.ReadAllBytes(Path.Combine(unpacked, "backup.json"))) as JsonObject; }
            catch (JsonException) { backup = null; }
            if (await RestoreSettings(backup) is { } refused) return refused;
            dns.RestoreHistory(unpacked);
        }
        finally { Directory.Delete(unpacked, recursive: true); }
    }
    return Results.Ok(new { ok = true });
});

// Encrypted DNS for the devices: DNS over TLS and over HTTPS, with a certificate for this server's name. The key is
// never given back (a path is: it is no secret).
api.MapGet("/encrypted", () =>
{
    var s = store.Read(c => c.Encrypted);
    return Results.Ok(new
    {
        enabled = s.Enabled, certificate = s.Certificate, key = EncryptedDns.IsPath(s.Key) ? s.Key : "", keySet = s.Key.Trim().Length > 0,
        httpsPort = s.HttpsPort, tlsPort = s.TlsPort, running = encrypted.Running, error = encrypted.Error, names = encrypted.Names, expires = encrypted.Expires,
        away = s.Away.Select(d => new { name = d.Name, token = d.Token, profile = d.Profile }),
    });
});
api.MapPut("/encrypted", (EncryptedRequest r) =>
{
    if (r.Certificate is not { Length: <= 100_000 } || r.Key is { Length: > 100_000 }) return Results.BadRequest(new { error = "A certificate and a key of up to 100 KB each." });
    var had = store.Read(c => c.Encrypted);
    var s = new EncryptedSettings
    {
        Enabled = r.Enabled, Certificate = r.Certificate, Key = string.IsNullOrWhiteSpace(r.Key) ? had.Key : r.Key,   // an empty key keeps the one there
        HttpsPort = r.HttpsPort, TlsPort = r.TlsPort, Away = had.Away,
    };
    if (EncryptedDns.Problem(s) is { } problem) return Results.BadRequest(new { error = problem });
    if (new[] { s.HttpsPort, s.TlsPort }.Any(p => p == store.WebPort || p == DnsFilter.Port)) return Results.BadRequest(new { error = "Those ports are the interface's or the DNS port: choose others." });
    store.Change(c => c.Encrypted = s);
    encrypted.Apply();
    return encrypted.Error is { } error ? Results.BadRequest(new { error }) : Results.Ok(new { ok = true });
});
api.MapPost("/encrypted/away", (AwayRequest r) =>
{
    if (r.Profile is not null && store.Read(c => c.Profiles.All(p => p.Id != r.Profile))) return Results.BadRequest(new { error = "No such profile." });
    string name = r.Name?.Trim() ?? "";
    if (name.Length is 0 or > 60 || name.Any(char.IsControl)) return Results.BadRequest(new { error = "Give the device a name of up to 60 characters." });
    if (store.Read(c => c.Encrypted.Away.Count) >= 100) return Results.BadRequest(new { error = "Up to 100 devices away from home." });
    string token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12));
    store.Change(c => { c.Encrypted.Away.RemoveAll(d => d.Name == name); c.Encrypted.Away.Add(new AwayDevice { Name = name, Token = token, Profile = r.Profile }); });
    return Results.Ok(new { name, token });
});
api.MapDelete("/encrypted/away/{name}", (string name) =>
{
    bool had = false;
    store.Change(c => had = c.Encrypted.Away.RemoveAll(d => d.Name == name) > 0);
    return had ? Results.Ok(new { ok = true }) : Results.NotFound();
});

// A second server: this one takes the settings of another Net Labs Home every minute. The key is never given back.
api.MapGet("/follow", () => store.Read(c => Results.Ok(new { url = c.Follow.Url, keySet = c.Follow.Key.Length > 0, at = dns.FollowedAt, error = dns.FollowError })));
api.MapPut("/follow", async (FollowRequest r) =>
    r.Url is not { Length: <= 300 } || r.Key is { Length: > 300 } ? Results.BadRequest(new { error = "The address and the key are up to 300 characters." })
    : await dns.SetFollow(r.Url, r.Key) is { } problem ? Results.BadRequest(new { error = problem }) : Results.Ok(new { ok = true }));

// Let's Encrypt: the name, how it is proven, and what came of it. The token is never given back.
api.MapGet("/acme", () => store.Read(c => Results.Ok(new
{
    domain = c.Acme.Domain, email = c.Acme.Email, proof = c.Acme.Proof, tokenSet = c.Acme.Token.Length > 0, state = acme.State, working = acme.Working,
    ours = c.Encrypted.Certificate == Acme.CertificateFile,
})));
api.MapPut("/acme", (AcmeRequest r) =>
{
    string domain = (r.Domain ?? "").Trim().ToLowerInvariant();
    if (domain.Length == 0) { store.Change(c => { c.Acme.Domain = ""; c.Acme.Token = ""; }); return Results.Ok(new { ok = true }); }
    if (r.Agree != true) return Results.BadRequest(new { error = "Let's Encrypt's Subscriber Agreement has to be accepted first." });
    var had = store.Read(c => c.Acme);
    var s = new AcmeSettings
    {
        Domain = domain, Email = (r.Email ?? "").Trim(), Proof = r.Proof ?? "http",
        Token = string.IsNullOrWhiteSpace(r.Token) ? (r.Proof == had.Proof ? had.Token : "") : r.Token.Trim(),   // an empty token keeps the one there
        AccountKey = had.AccountKey, AccountUrl = had.AccountUrl, Directory = had.Directory,
    };
    if (Acme.Problem(s) is { } problem) return Results.BadRequest(new { error = problem });
    store.Change(c => c.Acme = s);
    _ = acme.Renew(force: had.Domain != domain || !File.Exists(Acme.CertificateFile));
    return Results.Ok(new { ok = true });
});

// IPv6: router advertisements that name this server as the devices' DNS server.
api.MapGet("/ipv6", () => Results.Ok(new { on = store.Read(c => c.Ipv6Dns), state = dns.Ipv6State }));
api.MapPut("/ipv6", (Ipv6Request r) => { dns.AdvertiseIpv6(r.On); return r.On && dns.Ipv6State is { } s && !s.StartsWith("Named", StringComparison.Ordinal) ? Results.BadRequest(new { error = s }) : Results.Ok(new { ok = true }); });

// The profile an iPhone, iPad or Mac installs for encrypted DNS: opened on the device itself (the page shows a QR code of
// this address), so it needs no sign-in. The home's is no secret; a device's is guarded by its token, as its DNS address is.
IResult Apple(string? token)
{
    var device = encrypted.AwayOf(token);
    if (token is not null && device is null) return Results.NotFound();
    return encrypted.AppleProfile(device) is { } profile
        ? Results.File(Encoding.UTF8.GetBytes(profile), "application/x-apple-aspen-config", (device is null ? "netlabs-home" : "netlabs-home-" + device.Token[..6]) + ".mobileconfig")
        : Results.NotFound("Encrypted DNS isn't running on this server: turn it on in Settings first.");
}
app.MapGet("/apple", () => Apple(null));
app.MapGet("/apple/{token}", (string token) => Apple(token));

// The DHCP server: its settings, whether it runs, and the addresses it has given.
api.MapGet("/dhcp", () =>
{
    var s = store.Read(c => c.Dhcp);
    return Results.Ok(new
    {
        enabled = s.Enabled, from = s.From, to = s.To, router = s.Router, leaseHours = s.LeaseHours, @fixed = s.Fixed,
        running = dhcp.Running, error = dhcp.Error, server = dhcp.Network?.Server.ToString(), routerInUse = dhcp.Network?.Router.ToString(),
        leases = dhcp.Leases().OrderBy(l => Dhcp.Number(IPAddress.Parse(l.Lease.Address))).Select(l => new { mac = l.Mac, address = l.Lease.Address, host = l.Lease.Host, expires = l.Lease.Expires }),
    });
});
api.MapPut("/dhcp", async (DhcpSettings s) =>
{
    if (s.From is not { Length: <= 40 } || s.To is not { Length: <= 40 } || s.Router is not { Length: <= 40 } || s.Fixed is not { Length: <= 100_000 } || s.SecondDns is not { Length: <= 40 })
        return Results.BadRequest(new { error = "The DHCP settings don't read." });
    if ((s.Enabled || s.From.Length > 0) && Dhcp.Read(s).Error is { } problem) return Results.BadRequest(new { error = problem });
    store.Change(c => c.Dhcp = s);
    await dhcp.Apply();
    if (dhcp.Error is not { } error) return Results.Ok(new { ok = true });
    store.Change(c => c.Dhcp.Enabled = false);   // it didn't start: off, rather than trying again at every start
    return Results.BadRequest(new { error });
});

// AdGuard Home's settings brought over from its AdGuardHome.yaml: what was taken and what was left out, line by line.
api.MapPost("/import/adguard", async (RulesRequest r) =>
    r.Text is null || r.Text.Length > 4_000_000 ? Results.BadRequest(new { error = "The file is text of up to 4 MB." })
    : await AdGuardImport.Run(r.Text, dns, store) is { } said ? Results.Ok(new { said }) : Results.BadRequest(new { error = "That doesn't read as an AdGuardHome.yaml." }));

// Claude's connector (MCP over Streamable HTTP), signed in with a key like the rest of the API: Mcp.cs.
// (The return type said, or a lambda of HttpContext alone is taken for a RequestDelegate and its answer dropped.)
api.MapPost("/mcp", Task<IResult> (HttpContext ctx) => Mcp.Answer(ctx, store.WebPort, version));

// ---------------- styles and scripts for pages, sent to the home's browsers (PageScripts.cs) ----------------

var signer = new ScriptSigner(Store.Folder);
api.MapGet("/scripts", () => Results.Ok(store.Read(c => new
{
    key = signer.Fingerprint,   // for the page to show: what the extension's options show for this server
    scripts = c.Scripts.Select(s => new { id = s.Id, name = s.Name, kind = s.Kind, sites = s.Sites, enabled = s.Enabled, profiles = s.Profiles, updated = s.Updated, code = s.Code }).ToList(),
})));
// A new one (no id), or one changed whole.
IResult SaveScript(string? id, ScriptRequest r)
{
    var s = new PageScript { Name = r.Name ?? "", Kind = r.Kind ?? "", Code = r.Code ?? "", Sites = r.Sites ?? "", Enabled = r.Enabled ?? true, Profiles = [.. r.Profiles ?? []], Updated = DateTime.Now };
    string? problem = null;
    bool found = true;
    store.Change(c =>
    {
        problem = PageScripts.Problem(s, c.Profiles.Select(p => p.Id));
        if (problem is not null) return;
        if (id is null)
        {
            if (c.Scripts.Count >= PageScripts.MaxCount) { problem = "Up to 200 styles and scripts."; return; }
            s.Id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
            c.Scripts.Add(s);
        }
        else if (c.Scripts.FindIndex(x => x.Id == id) is >= 0 and var at) { s.Id = id; c.Scripts[at] = s; }
        else found = false;
    });
    return problem is not null ? Results.BadRequest(new { error = problem }) : found ? Results.Ok(new { id = s.Id, name = s.Name }) : Results.NotFound();
}
api.MapPost("/scripts", (ScriptRequest r) => SaveScript(null, r));
api.MapPut("/scripts/{id}", (string id, ScriptRequest r) => SaveScript(id, r));
api.MapDelete("/scripts/{id}", (string id) =>
{
    bool found = false;
    store.Change(c => found = c.Scripts.RemoveAll(s => s.Id == id) > 0);
    return found ? Results.Ok(new { ok = true }) : Results.NotFound();
});
// What the asking device's browser gets (Net Labs' extension): open to the home network, as /ask is, and signed.
api.MapGet("/scripts/mine", (HttpContext ctx) =>
{
    var who = Caller(ctx);
    string payload = store.Read(c => PageScripts.For(c, dns.ProfileOf(who), dns.NameOf(who.ToString()) ?? who.ToString(), DateTime.Now));
    return Results.Ok(new { payload, signature = signer.Sign(payload), key = signer.PublicKey });
});

api.MapGet("/keys", () => Results.Ok(store.Config.ApiKeys.Select(k => new { name = k.Name, created = k.Created })));
api.MapPost("/keys", (KeyRequest r) =>
{
    string name = r.Name?.Trim() ?? "";
    if (name.Length is 0 or > 60 || name.Any(char.IsControl)) return Results.BadRequest(new { error = "Give the key a name of up to 60 characters, like the PC it is for." });
    return Results.Ok(new { name, key = store.AddKey(name) });
});
api.MapDelete("/keys/{name}", (string name) => store.RemoveKey(name) ? Results.Ok(new { ok = true }) : Results.NotFound());

app.Run();
return 0;

// How a request is granted: "lift" (the device's profile, for half an hour) or "rule" (an allow rule for everyone).
static string Opens(string reason) => reason.StartsWith("Blocked service: ", StringComparison.Ordinal) || reason.StartsWith("Category: ", StringComparison.Ordinal)
    || reason.StartsWith("Time limit: ", StringComparison.Ordinal) || reason == Policy.OfflineList ? "lift" : "rule";

void SignIn(HttpContext ctx)
{
    string token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    foreach (var (t, ends) in sessions) if (ends <= DateTime.UtcNow) sessions.TryRemove(t, out _);
    sessions[TokenKey(token)] = store.Config.SessionDays == 0 ? DateTime.MaxValue : DateTime.UtcNow + SessionLength();
    SaveSessions();
    GiveCookie(ctx, token, SessionLength());
}

// The cookie's own life: the setting's days, or for always the most a browser keeps one (renewed while in use).
TimeSpan SessionLength() => store.Config.SessionDays > 0 ? TimeSpan.FromDays(store.Config.SessionDays) : TimeSpan.FromDays(400);

void GiveCookie(HttpContext ctx, string token, TimeSpan length) => ctx.Response.Cookies.Append(Cookie, token, new CookieOptions
{
    HttpOnly = true, SameSite = SameSiteMode.Strict, Secure = ctx.Request.IsHttps, Path = "/", MaxAge = length,
});

static string TokenKey(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

static Dictionary<string, DateTime> ReadSessions(string file)
{
    try { return JsonSerializer.Deserialize<Dictionary<string, DateTime>>(File.ReadAllText(file)) ?? []; }
    catch (Exception x) when (x is IOException or UnauthorizedAccessException or JsonException) { return []; }   // none yet, or unreadable: everyone signs in again
}

void SaveSessions()
{
    try
    {
        string temp = sessionsFile + ".new";
        File.WriteAllText(temp, JsonSerializer.Serialize(sessions.Where(s => s.Value > DateTime.UtcNow).ToDictionary(s => s.Key, s => s.Value)));
        File.Move(temp, sessionsFile, overwrite: true);
    }
    catch (Exception x) when (x is IOException or UnauthorizedAccessException) { Console.WriteLine("The sessions couldn't be saved: " + x.Message + ". Browsers sign in again after a restart."); }
}

record SetupRequest(string? Password);
record ScriptRequest(string? Name, string? Kind, string? Code, string? Sites, bool? Enabled, string[]? Profiles);
record SessionRequest(int Days);
record LoginRequest(string? Password, string? Code);
record CodeRequest(string? Code, string? Password);
record FollowRequest(string? Url, string? Key);
record Ipv6Request(bool On);
record AcmeRequest(string? Domain, string? Email, string? Proof, string? Token, bool? Agree);
record PasswordRequest(string? Current, string? New);
record KeyRequest(string? Name);
record ListsRequest(string[]? Sources);
record ListSwitch(string Source, bool Enabled);
record RulesRequest(string? Text);
record UpstreamsRequest(string[]? Servers);
record DeviceName(string? Address, string? Name);
record PauseRequest(int? Minutes);
record LogDaysRequest(int Days);
record PolicyRequest(string? Profile, Policy? Policy);
record AskRequest(string? Name, string? Note);
record ListScope(string Source, bool ProfilesOnly);
record AccessRequest(string? Allowed, string? Blocked, int StatsDays, bool Anonymize, int HttpsPort);
record NotifyRequest(string? Webhook, string? SmtpHost, int? SmtpPort, string? SmtpUser, string? SmtpPassword, string? From, string? To, bool NewDevices, bool Requests, bool Digest, string? Quarantine);
record LiftRequest(string? Profile, int? Minutes);
record DeviceProfile(string? Device, string? Profile);
record ServiceRequest(string? Name, string? Domains);
record AwayRequest(string? Name, string? Profile);
record EncryptedRequest(bool Enabled, string? Certificate, string? Key, int HttpsPort, int TlsPort);
