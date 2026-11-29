using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.RateLimiting;
using NetLabs;
using NetLabsHome;

// Net Labs Home: the web interface and its API, on one port (3000 unless set), for the home network only.
// --version prints the version; --selftest checks the logic that needs no network; --health asks the running server whether its page and its DNS answer (the Docker
// image has no shell).
string version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.0.0";
if (args.Contains("--version")) { Console.WriteLine(version); return 0; }
if (args.Contains("--selftest")) return SelfTest.Run();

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

// Setup is open until a password is set: the first to open the page from the home network sets it (as AdGuard Home
// and Pi-hole do). Nothing but the home network reaches the page at all.
var builder = WebApplication.CreateSlimBuilder(args);
builder.WebHost.ConfigureKestrel(k => k.ListenAnyIP(store.WebPort));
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
builder.Services.AddHostedService(sp => sp.GetRequiredService<DnsFilter>());
var app = builder.Build();
var dns = app.Services.GetRequiredService<DnsFilter>();
var encrypted = app.Services.GetRequiredService<EncryptedDns>();
var dhcp = app.Services.GetRequiredService<Dhcp>();
dns.DhcpName = dhcp.HostOf;
dns.DhcpMac = dhcp.MacOf;
var started = DateTime.UtcNow;
var sessions = new ConcurrentDictionary<string, DateTime>();   // cookie token -> when it ends
var SessionLength = TimeSpan.FromDays(7);
const string Cookie = "nlh", CsrfHeader = "X-Requested-With", CsrfValue = "netlabs-home";

app.Lifetime.ApplicationStarted.Register(() =>
{
    Console.WriteLine($"Net Labs Home {version}: the interface is on port {store.WebPort}; data in {Store.Folder}");
    if (store.NeedsSetup)
        Console.WriteLine($"Not set up yet. Open http://<this server's address>:{store.WebPort}/ and set its password.");
    encrypted.Apply();
    _ = dhcp.Apply();
});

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
    bool open = path == "/api/v1/ping" || path == "/api/v1/setup" || path == "/api/v1/login";
    bool byKey = ctx.Request.Headers.Authorization.ToString() is { } auth && auth.StartsWith("Bearer ", StringComparison.Ordinal)
                 && store.CheckKey(auth[7..].Trim());
    bool byCookie = !byKey && ctx.Request.Cookies[Cookie] is { } t && sessions.TryGetValue(t, out var ends) && ends > DateTime.UtcNow;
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
foreach (var (name, type) in new[] { ("index.html", "text/html; charset=utf-8"), ("app.css", "text/css; charset=utf-8"), ("app.js", "text/javascript; charset=utf-8"), ("icon.svg", "image/svg+xml"), ("icons.json", "application/json") })
{
    using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("www/" + name) ?? throw new InvalidOperationException($"www/{name} is not in the build");
    using var m = new MemoryStream();
    s.CopyTo(m);
    files[name] = (type, m.ToArray());
}
IResult Served(string name) => Results.Bytes(files[name].Body, files[name].Type);
app.MapGet("/", () => Served("index.html"));
app.MapGet("/{name}", (string name) => files.ContainsKey(name) && name != "index.html" ? Served(name) : Results.NotFound());

// ---------------- the API, version 1 ----------------

var api = app.MapGroup("/api/v1");
api.MapGet("/ping", () => Results.Ok(new { ok = true }));

api.MapGet("/setup", () => Results.Ok(new { needsSetup = store.NeedsSetup, version }));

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
    SignIn(ctx);
    return Results.Ok(new { ok = true });
}).RequireRateLimiting("tries");

api.MapPost("/logout", (HttpContext ctx) =>
{
    if (ctx.Request.Cookies[Cookie] is { } t) sessions.TryRemove(t, out _);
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

api.MapGet("/status", () => Results.Ok(new
{
    version,
    started,
    dns = new
    {
        running = dns.Running, error = dns.Error, listening = dns.Listening.Select(a => a.ToString()),
        upstreams = dns.Server.Upstreams.Select(u => new { address = u.Text, down = u.Down }),
        total = dns.Server.Total, blocked = dns.Server.Blocked, rules = dns.RuleCount, fetching = dns.Fetching, records = dns.RecordCount,
        paused = dns.PausedUntil is { } p, pausedUntil = dns.PausedUntil is { } until && until != DateTime.MaxValue ? until : (DateTime?)null,
        cache = dns.Server.Cache is { } c ? new { entries = c.Count, hits = c.Hits, misses = c.Misses } : null,
        logDays = store.Read(c => c.LogDays),
    },
}));

// The dashboard: today, or the last 7 or 30 days, as Net Labs' Dashboard shows them.
api.MapGet("/summary", (int? days) =>
{
    var s = dns.Stats.Summary(days is 7 or 30 ? days.Value : 1, DateTime.Now);
    var x = dns.Extra.For(days is 7 or 30 ? days.Value : 1, DateTime.Now);
    static object Top(List<(string Name, int Count)> l) => l.Select(t => new { name = t.Name, count = t.Count });
    return Results.Ok(new
    {
        queries = s.Queries, blocked = s.Blocked, averageMs = Math.Round(s.AverageMs, 1),
        querySeries = s.QuerySeries, blockedSeries = s.BlockedSeries, msSeries = s.MsSeries,
        // the curves' first point and their step: by the hour for up to a week, by the day beyond
        from = DateTime.Today.AddDays(1 - (days is 7 or 30 ? days.Value : 1)), hourly = days is not 30,
        topQueried = Top(s.TopQueried), topBlocked = Top(s.TopBlocked), byList = Top(s.ByList),
        devices = x.Devices.Select(d => new { address = d.Address, name = dns.NameOf(d.Address), count = d.Queries, blocked = d.Blocked }),
        upstreams = x.Upstreams.Select(u => new { address = u.Address, count = u.Answers, averageMs = Math.Round(u.AverageMs, 1) }),
        safeSearch = x.SafeSearch, services = x.Services, offline = x.Offline, cached = x.Cached,
    });
});

// The query log, newest first: the last 1000 from memory, then the 30 days on disk.
api.MapGet("/log", (int? limit, bool? blocked, string? search, string? client) =>
{
    var recent = dns.Server.Log().Select(QueryLog.Line.Of).ToList();
    return Results.Ok(recent.Concat(QueryLog.Older(recent.Count > 0 ? recent[^1].t : DateTime.Now))
        .Where(e => blocked != true || e.b is not null)
        .Where(e => string.IsNullOrEmpty(search) || e.n.Contains(search, StringComparison.OrdinalIgnoreCase))
        .Where(e => string.IsNullOrEmpty(client) || e.c == client)
        .Take(Math.Clamp(limit ?? 200, 1, 1000))
        .Select(e => new { time = e.t, name = e.n, type = e.ty, blockedBy = e.b, ms = e.ms, noAnswer = e.na, cached = e.ca, local = e.l, note = e.no, client = e.c, device = dns.NameOf(e.c) })
        .ToList());
});

// How long the log is kept on disk, and the log emptied (memory and disk; the dashboard's numbers stay).
api.MapPut("/log/days", (LogDaysRequest r) =>
{
    if (!Config.LogDayChoices.Contains(r.Days)) return Results.BadRequest(new { error = "Keep the log 0, 1, 7, 30 or 90 days." });
    dns.SetLogDays(r.Days);
    return Results.Ok(new { ok = true });
});
api.MapDelete("/log", () => { dns.ClearLog(); return Results.Ok(new { ok = true }); });

// The devices that asked since the start, with their names: given here, else their names on the network.
api.MapGet("/clients", () => Results.Ok(dns.Devices.OrderByDescending(d => d.Counts.Queries).Select(d => new
{
    address = d.Address.ToString(), name = dns.NameOf(d.Address.ToString()), host = d.Counts.Host,
    queries = d.Counts.Queries, blocked = d.Counts.Blocked, last = d.Counts.Last,
    mac = dns.MacOf(d.Address), profile = dns.ProfileOf(d.Address),
})));

// Blocked services, safe search and hours: the home's, and each profile's in its place for the devices in it.
api.MapGet("/services", () => Results.Ok(Services.All.GroupBy(s => s.Group).Select(g => new
{
    name = g.Key, services = g.Select(s => new { id = s.Id, name = s.Name, domains = g.Key == Services.OwnGroup ? s.Domains : null }),
})));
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
    lists = c.Lists.Select(l => new { name = l.Name, source = l.Source, enabled = l.Enabled, rules = l.Rules, updated = l.Updated, error = l.Error }).ToList(),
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
string[] NotBackedUp = [nameof(Config.PasswordHash), nameof(Config.PasswordSalt), nameof(Config.PasswordIterations), nameof(Config.ApiKeys), nameof(Config.PausedUntil), nameof(Config.WebPort), nameof(Config.Encrypted), nameof(Config.Dhcp)];
api.MapGet("/backup", () =>
{
    var node = store.Read(c => JsonSerializer.SerializeToNode(c))!.AsObject();
    foreach (var name in NotBackedUp) node.Remove(name);
    node.Insert(0, "backupOf", "Net Labs Home");
    node.Insert(1, "version", version);
    return Results.File(System.Text.Encoding.UTF8.GetBytes(node.ToJsonString(new JsonSerializerOptions { WriteIndented = true })),
        "application/json", $"netlabs-home-backup-{DateTime.Now:yyyy-MM-dd}.json");
});
api.MapPost("/restore", async (JsonObject backup) =>
{
    if (!(backup["backupOf"] is JsonValue v && v.TryGetValue(out string? of) && of == "Net Labs Home"))
        return Results.BadRequest(new { error = "That isn't a Net Labs Home backup." });
    Config? b;
    try { b = backup.Deserialize<Config>(); } catch (JsonException) { b = null; }
    if (b is null) return Results.BadRequest(new { error = "The backup doesn't read." });
    return await dns.Restore(b) is { } problem ? Results.BadRequest(new { error = problem }) : Results.Ok(new { ok = true });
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
    if (s.From is not { Length: <= 40 } || s.To is not { Length: <= 40 } || s.Router is not { Length: <= 40 } || s.Fixed is not { Length: <= 100_000 })
        return Results.BadRequest(new { error = "The DHCP settings don't read." });
    if ((s.Enabled || s.From.Length > 0) && Dhcp.Read(s).Error is { } problem) return Results.BadRequest(new { error = problem });
    store.Change(c => c.Dhcp = s);
    await dhcp.Apply();
    if (dhcp.Error is not { } error) return Results.Ok(new { ok = true });
    store.Change(c => c.Dhcp.Enabled = false);   // it didn't start: off, rather than trying again at every start
    return Results.BadRequest(new { error });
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

void SignIn(HttpContext ctx)
{
    string token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    foreach (var (t, ends) in sessions) if (ends <= DateTime.UtcNow) sessions.TryRemove(t, out _);
    sessions[token] = DateTime.UtcNow + SessionLength;
    ctx.Response.Cookies.Append(Cookie, token, new CookieOptions
    {
        HttpOnly = true, SameSite = SameSiteMode.Strict, Secure = ctx.Request.IsHttps, Path = "/", MaxAge = SessionLength,
    });
}

record SetupRequest(string? Password);
record LoginRequest(string? Password);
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
record LiftRequest(string? Profile, int? Minutes);
record DeviceProfile(string? Device, string? Profile);
record ServiceRequest(string? Name, string? Domains);
record AwayRequest(string? Name, string? Profile);
record EncryptedRequest(bool Enabled, string? Certificate, string? Key, int HttpsPort, int TlsPort);
