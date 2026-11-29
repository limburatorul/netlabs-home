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
// --version prints the version; --health asks the running server whether its page and its DNS answer (the Docker
// image has no shell).
string version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.0.0";
if (args.Contains("--version")) { Console.WriteLine(version); return 0; }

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

// Setup is open until a password is set. From another device it needs this code, which only someone who can read the
// server's log (journalctl, docker logs) sees: otherwise any device on the network could set the password first.
string? setupCode = store.NeedsSetup ? Code() : null;

var builder = WebApplication.CreateSlimBuilder(args);
builder.WebHost.ConfigureKestrel(k => k.ListenAnyIP(store.WebPort));
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    // Passwords and setup codes: five tries a minute per address.
    o.AddPolicy("tries", ctx => RateLimitPartition.GetFixedWindowLimiter(ctx.Connection.RemoteIpAddress?.ToString() ?? "",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
});
builder.Services.AddSingleton(store);
builder.Services.AddSingleton<DnsFilter>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<DnsFilter>());
var app = builder.Build();
var dns = app.Services.GetRequiredService<DnsFilter>();
var started = DateTime.UtcNow;
var sessions = new ConcurrentDictionary<string, DateTime>();   // cookie token -> when it ends
var SessionLength = TimeSpan.FromDays(7);
const string Cookie = "nlh", CsrfHeader = "X-Requested-With", CsrfValue = "netlabs-home";

app.Lifetime.ApplicationStarted.Register(() =>
{
    Console.WriteLine($"Net Labs Home {version}: the interface is on port {store.WebPort}; data in {Store.Folder}");
    if (setupCode is not null)
        Console.WriteLine($"Not set up yet. Open http://<this server's address>:{store.WebPort}/ and enter the setup code {setupCode}.");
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

// ---------------- the interface: three files inside the binary ----------------

var files = new Dictionary<string, (string Type, byte[] Body)>();
foreach (var (name, type) in new[] { ("index.html", "text/html; charset=utf-8"), ("app.css", "text/css; charset=utf-8"), ("app.js", "text/javascript; charset=utf-8"), ("icon.svg", "image/svg+xml") })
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

api.MapGet("/setup", (HttpContext ctx) => Results.Ok(new { needsSetup = store.NeedsSetup, local = IsLocal(ctx), version }));

api.MapPost("/setup", (HttpContext ctx, SetupRequest r) =>
{
    if (!store.NeedsSetup) return Results.Conflict(new { error = "Net Labs Home is set up already: sign in." });
    if (!IsLocal(ctx) && !SameText(Plain(r.Code), Plain(setupCode)))
        return Results.BadRequest(new { error = "That isn't the setup code. It is in the server's log: journalctl -u netlabs-home, or docker logs netlabs-home." });
    if (r.Password is not { Length: >= 8 }) return Results.BadRequest(new { error = "Choose a password of 8 characters or more." });
    store.SetPassword(r.Password);
    setupCode = null;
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
    static object Top(List<(string Name, int Count)> l) => l.Select(t => new { name = t.Name, count = t.Count });
    return Results.Ok(new
    {
        queries = s.Queries, blocked = s.Blocked, averageMs = Math.Round(s.AverageMs, 1),
        querySeries = s.QuerySeries, blockedSeries = s.BlockedSeries,
        topQueried = Top(s.TopQueried), topBlocked = Top(s.TopBlocked), byList = Top(s.ByList),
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
        .Select(e => new { time = e.t, name = e.n, type = e.ty, blockedBy = e.b, ms = e.ms, noAnswer = e.na, cached = e.ca, local = e.l, client = e.c, device = dns.NameOf(e.c) })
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
})));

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
string[] NotBackedUp = [nameof(Config.PasswordHash), nameof(Config.PasswordSalt), nameof(Config.PasswordIterations), nameof(Config.ApiKeys), nameof(Config.PausedUntil), nameof(Config.WebPort)];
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

static bool IsLocal(HttpContext ctx) => ctx.Connection.RemoteIpAddress is { } a && IPAddress.IsLoopback(a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a);

static bool SameText(string a, string b) =>
    CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(a), System.Text.Encoding.UTF8.GetBytes(b));

// The setup code as typed, with or without its dash, in either case.
static string Plain(string? code) => new((code ?? "").Where(char.IsLetterOrDigit).Select(char.ToUpperInvariant).ToArray());

// Eight letters and digits that can't be mistaken for each other, as XXXX-XXXX.
static string Code()
{
    const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    var c = Enumerable.Range(0, 8).Select(_ => Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)]).ToArray();
    return $"{new string(c, 0, 4)}-{new string(c, 4, 4)}";
}

record SetupRequest(string? Code, string? Password);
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
