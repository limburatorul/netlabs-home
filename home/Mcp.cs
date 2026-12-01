using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetLabsHome;

/// <summary>
/// Claude's connector, inside the server: MCP over Streamable HTTP at /api/v1/mcp, JSON-RPC 2.0 in, one JSON answer out
/// (no event stream, no session), hand-rolled on System.Text.Json as Net Labs' own connector is. It signs in as the API
/// does, with a key from Settings → Keys as its bearer token, and each tool is a call to this same API with that key:
/// whatever the page checks and refuses, the tools check and refuse too.
/// </summary>
static class Mcp
{
    // The protocol revisions this endpoint really speaks, newest first. Older ones used another HTTP transport (SSE).
    static readonly string[] Versions = ["2025-11-25", "2025-06-18"];

    const string Instructions =
        "Net Labs Home is this home network's DNS filter, like AdGuard Home or Pi-hole: every device asks it for names, and it blocks ads, trackers and what the "
        + "lists, the blocked services, the profiles' hours and time limits say. These tools read what it sees (the dashboard's numbers, the query log, the devices, "
        + "the lists and rules, the requests to unblock a site) and change it as its page does. Times are the server's local time.";

    // Lists can take a while to download; nothing else comes near.
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromMinutes(3) };

    record Tool(string Name, string Description, bool Changes, JsonObject Properties, string[] Required, Func<JsonObject, Api, Task<string>> Run);

    /// <summary>This API, asked as the MCP client signed in: its key (or the page's cookie) goes along.</summary>
    sealed class Api(HttpContext ctx, int port)
    {
        public async Task<string> Call(HttpMethod method, string path, JsonNode? body = null)
        {
            using var request = new HttpRequestMessage(method, $"http://127.0.0.1:{port}/api/v1/{path}");
            foreach (var header in new[] { "Authorization", "Cookie" })
                if (ctx.Request.Headers[header].ToString() is { Length: > 0 } value) request.Headers.TryAddWithoutValidation(header, value);
            request.Headers.Add("X-Requested-With", "netlabs-home");
            if (body is not null) request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
            using var response = await Http.SendAsync(request, ctx.RequestAborted);
            string text = await response.Content.ReadAsStringAsync(ctx.RequestAborted);
            if (response.IsSuccessStatusCode) return text;
            // the API's own words ({"error": "..."}) when it gave some
            string? said = null;
            try { said = JsonNode.Parse(text)?["error"]?.GetValue<string>(); } catch (Exception x) when (x is JsonException or InvalidOperationException) { }
            throw new Refused(said ?? $"{(int)response.StatusCode} {response.ReasonPhrase}");
        }

        public Task<string> Get(string path) => Call(HttpMethod.Get, path);
    }

    sealed class Refused(string message) : Exception(message);

    // ---------------- the tools ----------------

    static JsonObject Text(string d) => new() { ["type"] = "string", ["description"] = d };
    static JsonObject Integer(string d) => new() { ["type"] = "integer", ["description"] = d };
    static JsonObject Flag(string d) => new() { ["type"] = "boolean", ["description"] = d };
    static JsonObject Choice(string d, params string[] values) => new() { ["type"] = "string", ["description"] = d, ["enum"] = new JsonArray([.. values.Select(v => JsonValue.Create(v))]) };
    static JsonObject Props(params (string Name, JsonObject Schema)[] p) => new(p.Select(x => KeyValuePair.Create(x.Name, (JsonNode?)x.Schema)));

    static string? Str(JsonObject a, string name) => a[name] is JsonValue v && v.TryGetValue(out string? s) && s.Trim().Length > 0 ? s.Trim() : null;
    static int? Int(JsonObject a, string name) => a[name] is JsonValue v && v.TryGetValue(out int i) ? i : null;
    static bool? Bool(JsonObject a, string name) => a[name] is JsonValue v && v.TryGetValue(out bool b) ? b : null;
    static string Q(string? s) => Uri.EscapeDataString(s ?? "");

    const string DeviceHelp = "A device's IP address, as get_devices shows it.";
    const string ProfileHelp = "A profile's id from get_profiles; leave it out for the home (every device in no profile).";

    static readonly Tool[] Tools =
    [
        new("get_status", "Whether the filter runs and how: its version, the upstream servers and whether they answer, rules loaded, queries and blocks since the start, "
            + "whether blocking is paused and until when, the cache, and the server's load, memory and temperature (Linux).", false, Props(), [],
            (_, api) => api.Get("status")),
        new("get_summary", "The dashboard: queries, blocked and the average answer time over a period, by the hour or the day; the most asked and most blocked names, "
            + "what each list blocked, the busiest devices and the upstream servers' times.", false,
            Props(("days", Integer("1 (today, the default), 7 or 30; 90 when the numbers are kept 90 days."))), [],
            (a, api) => api.Get($"summary?days={Int(a, "days") ?? 1}")),
        new("get_query_log", "The query log, newest first: each name asked, its type, by which device, how long the answer took, and what blocked it if anything.", false,
            Props(("limit", Integer("How many (default 100, up to 1000).")), ("blocked_only", Flag("Only the blocked ones.")),
                  ("search", Text("Only names containing this.")), ("device", Text($"Only this device's. {DeviceHelp}"))), [],
            (a, api) => api.Get($"log?limit={Math.Clamp(Int(a, "limit") ?? 100, 1, 1000)}&blocked={Bool(a, "blocked_only") == true}&search={Q(Str(a, "search"))}&client={Q(Str(a, "device"))}")),
        new("get_devices", "The devices that asked since the start (address, name, queries, blocked, last seen, MAC, profile), and those seen before that haven't since.", false,
            Props(), [], (_, api) => api.Get("clients")),
        new("check_name", "What the filter does with a name, for the home or for one device: blocked or not, and why (which list, rule, service, profile or hour).", false,
            Props(("name", Text("A name like example.com.")), ("device", Text($"Ask as this device. {DeviceHelp}"))), ["name"],
            (a, api) => api.Get($"check?name={Q(Str(a, "name"))}&device={Q(Str(a, "device"))}")),
        new("get_lists", "The filter lists (source, on or off, rules, when updated, any error) and the custom rules' text, one rule a line in AdGuard's syntax.", false,
            Props(), [], (_, api) => api.Get("lists")),
        new("get_requests", "Devices' requests to unblock a site, waiting for an answer: who asked, for which name, what blocks it, their note.", false,
            Props(), [], (_, api) => api.Get("requests")),
        new("get_profiles", "The home's policy and each profile's (Kids, Guests…): the blocked services and categories, safe search, hours without internet, daily time limits, "
            + "and the devices in each.", false, Props(), [], (_, api) => api.Get("profiles")),
        new("get_services", "The services that can be blocked (YouTube, TikTok…) and the categories, with the ids set_policy takes.", false, Props(), [],
            async (_, api) => $"{{\"services\":{await api.Get("services")},\"categories\":{await api.Get("categories")}}}"),
        new("get_usage", "What a profile has used today of its daily time limits, in minutes by service.", false,
            Props(("profile", Text(ProfileHelp))), [], (a, api) => api.Get($"usage?profile={Q(Str(a, "profile") ?? "home")}")),

        new("pause_blocking", "Pauses blocking for every device, for some minutes or until resumed. Local records and the bypass protection stay on.", true,
            Props(("minutes", Integer("1 to 1440; leave it out to pause until resumed."))), [],
            (a, api) => api.Call(HttpMethod.Post, "pause", new JsonObject { ["minutes"] = Int(a, "minutes") })),
        new("resume_blocking", "Ends a pause: blocking is back at once.", true, Props(), [], (_, api) => api.Call(HttpMethod.Post, "resume")),
        new("answer_request", "Answers a device's request to unblock a site, as the Dashboard does. approve: what a list or a rule blocks gets an allow rule for every "
            + "device; what a profile blocks (a service, a category, a limit, the hours) is lifted for that device's profile for half an hour. deny: the request is dropped.", true,
            Props(("id", Text("The request's id from get_requests.")), ("answer", Choice("approve or deny.", "approve", "deny"))), ["id", "answer"],
            (a, api) => Str(a, "answer") == "approve" ? api.Call(HttpMethod.Post, $"requests/{Q(Str(a, "id"))}/approve") : api.Call(HttpMethod.Delete, $"requests/{Q(Str(a, "id"))}")),
        new("add_rule", "Allows or blocks a domain and its subdomains for every device, with a custom rule (@@||domain^ or ||domain^).", true,
            Props(("domain", Text("A name like example.com.")), ("action", Choice("allow or block.", "allow", "block"))), ["domain", "action"],
            async (a, api) =>
            {
                string domain = (Str(a, "domain") ?? "").TrimEnd('.').ToLowerInvariant();
                if (domain.Length is 0 or > 253 || domain.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))) throw new Refused("Give a name like example.com.");
                return await EditRules(api, lines => { string rule = (Str(a, "action") == "allow" ? "@@||" : "||") + domain + "^"; if (!lines.Contains(rule)) lines.Add(rule); });
            }),
        new("remove_rule", "Removes a line from the custom rules, exactly as get_lists shows it.", true,
            Props(("rule", Text("The rule's line."))), ["rule"],
            (a, api) => EditRules(api, lines => { if (lines.RemoveAll(l => l.Trim() == Str(a, "rule")) == 0) throw new Refused("No custom rule is that line."); })),
        new("set_list", "Turns a filter list on or off.", true,
            Props(("source", Text("The list's source, as get_lists shows it.")), ("enabled", Flag("On (true) or off (false)."))), ["source", "enabled"],
            (a, api) => api.Call(HttpMethod.Put, "lists/enabled", new JsonObject { ["source"] = Str(a, "source"), ["enabled"] = Bool(a, "enabled") == true })),
        new("add_lists", "Adds filter lists by their addresses and downloads them.", true,
            Props(("sources", new JsonObject { ["type"] = "array", ["items"] = new JsonObject { ["type"] = "string" }, ["description"] = "1 to 200 list addresses (https://…)." })), ["sources"],
            (a, api) => api.Call(HttpMethod.Post, "lists", new JsonObject { ["sources"] = a["sources"]?.DeepClone() })),
        new("remove_list", "Removes a filter list.", true, Props(("source", Text("The list's source, as get_lists shows it."))), ["source"],
            (a, api) => api.Call(HttpMethod.Delete, $"lists?source={Q(Str(a, "source"))}")),
        new("update_lists", "Downloads every list again now.", true, Props(), [], (_, api) => api.Call(HttpMethod.Post, "lists/update")),
        new("name_device", "Names a device, or takes its name back (no name).", true,
            Props(("address", Text(DeviceHelp)), ("name", Text("Up to 60 characters; leave it out to take the name back."))), ["address"],
            (a, api) => api.Call(HttpMethod.Put, "clients/name", new JsonObject { ["address"] = Str(a, "address"), ["name"] = Str(a, "name") })),
        new("set_device_profile", "Puts a device in a profile, or back with the home (no profile).", true,
            Props(("device", Text(DeviceHelp)), ("profile", Text("The profile's id from get_profiles; leave it out for the home."))), ["device"],
            (a, api) => api.Call(HttpMethod.Put, "clients/profile", new JsonObject { ["device"] = Str(a, "device"), ["profile"] = Str(a, "profile") })),
        new("set_policy", "Changes the home's policy or a profile's: only the fields given change, the rest stay as get_profiles shows them. Fields: services and categories "
            + "(lists of ids from get_services, blocked), safeSearch (true/false), lists (true: the filter lists apply), offline and serviceHours (lists of {from, to, days} "
            + "with times like 22:00 and days 0 = Sunday to 6), limits ({service id: minutes a day}).", true,
            Props(("profile", Text(ProfileHelp)), ("changes", new JsonObject { ["type"] = "object", ["description"] = "The fields to change and their new values." })), ["changes"],
            async (a, api) =>
            {
                if (a["changes"] is not JsonObject changes) throw new Refused("Give the fields to change.");
                string? profile = Str(a, "profile");
                var all = JsonNode.Parse(await api.Get("profiles"))!;
                var policy = (profile is null ? all["home"] : all["profiles"]?.AsArray().FirstOrDefault(p => p?["id"]?.GetValue<string>() == profile)?["policy"])?.AsObject()
                             ?? throw new Refused("No such profile.");
                foreach (var (key, value) in changes) policy[key] = value?.DeepClone();
                return await api.Call(HttpMethod.Put, "policy", new JsonObject { ["profile"] = profile, ["policy"] = policy.DeepClone() });
            }),
        new("lift_policy", "Lifts the blocked services and the hours without internet of the home or a profile for some minutes (\"half an hour more\"); no minutes puts them back.", true,
            Props(("profile", Text(ProfileHelp)), ("minutes", Integer("1 to 1440; leave it out to end a lift."))), [],
            (a, api) => api.Call(HttpMethod.Post, "policy/lift", new JsonObject { ["profile"] = Str(a, "profile"), ["minutes"] = Int(a, "minutes") })),
    ];

    /// <summary>The custom rules, a line at a time: read, changed, saved.</summary>
    static async Task<string> EditRules(Api api, Action<List<string>> change)
    {
        var lines = (JsonNode.Parse(await api.Get("lists"))?["customRules"]?.GetValue<string>() ?? "").Replace("\r", "").Split('\n').ToList();
        change(lines);
        return await api.Call(HttpMethod.Put, "rules", new JsonObject { ["text"] = string.Join('\n', lines).Trim() });
    }

    static JsonArray Definitions() => [.. Tools.Select(t => (JsonNode)new JsonObject
    {
        ["name"] = t.Name,
        ["description"] = t.Description,
        ["inputSchema"] = new JsonObject { ["type"] = "object", ["properties"] = t.Properties.DeepClone(), ["required"] = new JsonArray([.. t.Required.Select(r => JsonValue.Create(r))]) },
        ["annotations"] = new JsonObject { ["readOnlyHint"] = !t.Changes, ["destructiveHint"] = t.Changes, ["openWorldHint"] = false },
    })];

    // ---------------- the endpoint ----------------

    /// <summary>One JSON-RPC message posted to /api/v1/mcp, already signed in by the API's own check.</summary>
    public static async Task<IResult> Answer(HttpContext ctx, int port, string version)
    {
        // DNS rebinding: a page of another site that names this server's address must not reach it (the spec's must).
        if (ctx.Request.Headers.Origin.ToString() is { Length: > 0 } origin
            && (!Uri.TryCreate(origin, UriKind.Absolute, out var from) || !string.Equals(from.Authority, ctx.Request.Host.Value, StringComparison.OrdinalIgnoreCase)))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        JsonNode? id;
        string method;
        JsonObject parameters;
        try
        {
            if (await JsonNode.ParseAsync(ctx.Request.Body, cancellationToken: ctx.RequestAborted) is not JsonObject message)   // a batch too: gone since 2025-06-18
                return Reply(Error(null, -32600, "Invalid Request"), 400);
            id = message["id"]?.DeepClone();
            method = message["method"] is JsonValue m && m.TryGetValue(out string? name) ? name : "";
            parameters = message["params"] as JsonObject ?? new JsonObject();
        }
        catch (JsonException) { return Reply(Error(null, -32700, "Parse error"), 400); }
        catch (ArgumentException) { return Reply(Error(null, -32600, "Invalid Request"), 400); }   // a key written twice
        if (id is null) return Results.StatusCode(StatusCodes.Status202Accepted);   // a notification (notifications/initialized) or a response: nothing to answer

        JsonNode? result;
        switch (method)
        {
            case "initialize":
                result = new JsonObject
                {
                    ["protocolVersion"] = parameters["protocolVersion"] is JsonValue p && p.TryGetValue(out string? asked) && Versions.Contains(asked) ? asked : Versions[0],
                    ["capabilities"] = new JsonObject { ["tools"] = new JsonObject() },
                    ["serverInfo"] = new JsonObject { ["name"] = "netlabs-home", ["version"] = version },
                    ["instructions"] = Instructions,
                };
                break;
            case "ping": result = new JsonObject(); break;
            case "tools/list": result = new JsonObject { ["tools"] = Definitions() }; break;
            case "tools/call":
                string toolName = parameters["name"] is JsonValue n && n.TryGetValue(out string? t) ? t : "";
                if (Tools.FirstOrDefault(x => x.Name == toolName) is not { } tool) return Reply(Error(id, -32602, $"Unknown tool: {toolName}"));
                string text;
                bool failed = false;
                try { text = await tool.Run(parameters["arguments"] as JsonObject ?? [], new Api(ctx, port)); }
                catch (Exception x) when (x is Refused or HttpRequestException or JsonException or InvalidOperationException or KeyNotFoundException)
                {
                    (text, failed) = (x.Message, true);   // a tool's failure is the tool's answer, for the model to read
                }
                result = new JsonObject { ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = text }), ["isError"] = failed };
                break;
            default: return Reply(Error(id, -32601, $"Method not found: {method}"));
        }
        return Reply(new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["result"] = result });
    }

    static IResult Reply(JsonObject message, int status = 200) => Results.Text(message.ToJsonString(), "application/json", Encoding.UTF8, status);

    static JsonObject Error(JsonNode? id, int code, string text) => new()
    {
        ["jsonrpc"] = "2.0",
        ["id"] = id,
        ["error"] = new JsonObject { ["code"] = code, ["message"] = text },
    };
}
