using System.Net;
using NetLabs;

namespace NetLabsHome;

/// <summary>
/// A reader for the YAML that AdGuard Home writes (AdGuardHome.yaml): maps and lists by indentation, plain and quoted
/// values, [] and {}. Not YAML at large: no anchors, no multi-line values, no flow lists with items.
/// </summary>
public static class MiniYaml
{
    /// <summary>The document as nested Dictionary&lt;string, object?&gt;, List&lt;object?&gt; and string; null when it doesn't read.</summary>
    public static Dictionary<string, object?>? Read(string text)
    {
        var lines = text.Replace("\r", "").Split('\n').Where(l => l.Trim().Length > 0 && !l.TrimStart().StartsWith('#') && l.Trim() != "---")
            .Select(l => (Indent: l.Length - l.TrimStart(' ').Length, Text: l.Trim())).ToList();
        try
        {
            int at = 0;
            return lines.Count > 0 && Block(lines, ref at, lines[0].Indent) is Dictionary<string, object?> map && at == lines.Count ? map : null;
        }
        catch (FormatException) { return null; }
    }

    static object? Block(List<(int Indent, string Text)> lines, ref int at, int indent) =>
        lines[at].Text.StartsWith("- ", StringComparison.Ordinal) || lines[at].Text == "-" ? List(lines, ref at, indent) : Map(lines, ref at, indent);

    static Dictionary<string, object?> Map(List<(int Indent, string Text)> lines, ref int at, int indent)
    {
        var map = new Dictionary<string, object?>();
        while (at < lines.Count && lines[at].Indent == indent && !lines[at].Text.StartsWith("- ", StringComparison.Ordinal))
        {
            var (key, value) = Pair(lines[at].Text);
            at++;
            map[key] = value is not null ? Scalar(value)
                : at < lines.Count && (lines[at].Indent > indent || (lines[at].Indent == indent && lines[at].Text.StartsWith("- ", StringComparison.Ordinal))) ? Block(lines, ref at, lines[at].Indent)
                : null;
        }
        if (at < lines.Count && lines[at].Indent > indent) throw new FormatException();
        return map;
    }

    static List<object?> List(List<(int Indent, string Text)> lines, ref int at, int indent)
    {
        var list = new List<object?>();
        while (at < lines.Count && lines[at].Indent == indent && (lines[at].Text.StartsWith("- ", StringComparison.Ordinal) || lines[at].Text == "-"))
        {
            string item = lines[at].Text.Length > 1 ? lines[at].Text[2..].Trim() : "";
            // "- key: value" starts a map whose other keys sit two columns in; anything else is a value
            if (item.Length > 0 && item[0] is not ('\'' or '"') && IsPair(item))
            {
                lines[at] = (indent + 2, item);
                list.Add(Map(lines, ref at, indent + 2));
            }
            else { list.Add(Scalar(item)); at++; }
        }
        return list;
    }

    static bool IsPair(string text) { int c = text.IndexOf(':'); return c > 0 && (c == text.Length - 1 || text[c + 1] == ' ') && !text[..c].Contains(' '); }

    static (string Key, string? Value) Pair(string text)
    {
        int c = text.IndexOf(':');
        if (c <= 0) throw new FormatException();
        string value = text[(c + 1)..].Trim();
        return (text[..c].Trim().Trim('"', '\''), value.Length == 0 ? null : value);
    }

    static object? Scalar(string value)
    {
        if (value is "[]") return new List<object?>();
        if (value is "{}") return new Dictionary<string, object?>();
        if (value is "null" or "~" or "") return null;
        if (value.Length >= 2 && value[0] == '\'' && value[^1] == '\'') return value[1..^1].Replace("''", "'");
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"') return value[1..^1].Replace("\\\"", "\"").Replace("\\\\", "\\");
        int comment = value.IndexOf(" #", StringComparison.Ordinal);
        return comment > 0 ? value[..comment].Trim() : value;
    }
}

/// <summary>AdGuard Home's settings brought over: what Net Labs Home has a place for is taken, the rest is named as left out.</summary>
public static class AdGuardImport
{
    // AdGuard Home's names for the services that are called otherwise here
    static readonly Dictionary<string, string> ServiceIds = new()
    {
        ["twitter"] = "x", ["hbomax"] = "max", ["amazon_streaming"] = "primevideo", ["epic_games"] = "epicgames", ["riot_games"] = "riot",
        ["xboxlive"] = "xbox", ["blizzard_entertainment"] = "blizzard", ["battle_net"] = "blizzard", ["electronic_arts"] = "ea", ["origin"] = "ea",
        ["rockstar_games"] = "rockstar", ["leagueoflegends"] = "riot", ["valorant"] = "riot", ["openai"] = "chatgpt", ["meta_ai"] = "metaai",
        ["williamhill"] = "williamhill", ["playstation"] = "playstation", ["disneyplus"] = "disneyplus",
    };

    static Dictionary<string, object?>? Map(object? o) => o as Dictionary<string, object?>;
    static List<object?> List(object? o) => o as List<object?> ?? [];
    static IEnumerable<string> Strings(object? o) => List(o).OfType<string>();
    static bool True(object? o) => o is string s && s.Equals("true", StringComparison.OrdinalIgnoreCase);

    /// <summary>Brings an AdGuardHome.yaml over. What was done and what was left out, line by line; null when the file doesn't read.</summary>
    public static async Task<List<string>?> Run(string yaml, DnsFilter dns, Store store)
    {
        if (MiniYaml.Read(yaml) is not { } doc || (Map(doc.GetValueOrDefault("dns")) is null && !doc.ContainsKey("filters"))) return null;
        var said = new List<string>();
        var d = Map(doc.GetValueOrDefault("dns")) ?? [];
        var filtering = Map(doc.GetValueOrDefault("filtering")) ?? [];

        // upstream servers; "[/domain/]server" lines are names asked of another server
        var upstreams = new List<string>(); var forwards = new List<string>(); int unread = 0;
        foreach (string line in Strings(d.GetValueOrDefault("upstream_dns")).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')))
        {
            if (line.StartsWith("[/", StringComparison.Ordinal) && line.IndexOf("/]", StringComparison.Ordinal) is int end and > 2)
            {
                string server = line[(end + 2)..].Trim();
                foreach (string domain in line[2..end].Split('/', StringSplitOptions.RemoveEmptyEntries))
                    if (Reads(server)) forwards.Add($"{domain} {server}"); else unread++;
            }
            else if (Reads(line)) upstreams.Add(line); else unread++;
        }
        if (upstreams.Count > 0)
            said.Add(dns.SetUpstreams(upstreams.Take(8).ToList()) is { } bad ? "Upstream servers left as they were: " + bad : $"Upstream servers: {upstreams.Count} taken.");
        if (forwards.Count > 0)
        {
            string had = store.Read(c => c.Forwards);
            said.Add(dns.SetForwards((had.TrimEnd() + "\n" + string.Join('\n', forwards)).Trim()) is { } bad ? "Names asked of another server left out: " + bad : $"Names asked of another server: {forwards.Count} taken.");
        }
        if (unread > 0) said.Add($"{unread} upstream server(s) left out: Net Labs Home asks an address, tls:// or https:// (not a plain name, quic:// or sdns://).");

        // how it asks and answers
        var options = dns.Options;
        var next = new DnsOptions
        {
            Race = (d.GetValueOrDefault("upstream_mode") as string) == "parallel" || True(d.GetValueOrDefault("all_servers")) || options.Race,
            ServeStale = True(d.GetValueOrDefault("cache_optimistic")) || options.ServeStale,
            BlockMode = (d.GetValueOrDefault("blocking_mode") as string) switch { "nxdomain" => 1, "refused" => 2, null => options.BlockMode, _ => 0 },
            Fallback = Strings(d.GetValueOrDefault("fallback_dns")).Where(Reads).Take(4).ToList() is { Count: > 0 } f ? f : options.Fallback,
            Rebinding = options.Rebinding, LookAlikes = options.LookAlikes, VersionCheck = options.VersionCheck,
        };
        if (dns.SetOptions(next) is null) said.Add("How it asks and answers: the blocked answer's kind, asking every server at once, kept answers and fallback servers, as AdGuard Home had them.");

        // filter lists, by address
        var lists = List(doc.GetValueOrDefault("filters")).Select(Map).OfType<Dictionary<string, object?>>()
            .Select(l => (Url: l.GetValueOrDefault("url") as string ?? "", On: True(l.GetValueOrDefault("enabled")))).Where(l => l.Url.Length > 0).ToList();
        var web = lists.Where(l => l.Url.StartsWith("http", StringComparison.OrdinalIgnoreCase)).ToList();
        if (web.Count > 0 && await dns.Add(web.Select(l => l.Url)) is { } done)
        {
            foreach (var (url, on) in web.Where(l => !l.On))   // one that was off there is off here
                store.Change(c => { if (c.Lists.FirstOrDefault(l => l.Source == url) is { } l) l.Enabled = false; });
            await dns.Rebuild();
            said.Add($"Filter lists: {done.Added.Count} added" + (done.Problems.Count > 0 ? $", {done.Problems.Count} not ({string.Join("; ", done.Problems.Take(3))})." : "."));
        }
        if (lists.Count > web.Count) said.Add($"{lists.Count - web.Count} filter list(s) kept as files on the AdGuard Home machine were left out.");
        if (List(doc.GetValueOrDefault("whitelist_filters")).Count is > 0 and var allowLists) said.Add($"{allowLists} allowlist subscription(s) left out: Net Labs Home has allow rules, not allow lists.");

        // custom rules: added to those here, once each
        var theirs = Strings(doc.GetValueOrDefault("user_rules")).ToList();
        if (theirs.Count > 0)
        {
            var mine = store.Read(c => c.CustomRules).Split('\n').Select(l => l.TrimEnd('\r')).ToList();
            var fresh = theirs.Where(r => !mine.Contains(r)).ToList();
            store.Change(c => c.CustomRules = string.Join('\n', mine.Concat(fresh)).Trim());
            await dns.Rebuild();
            said.Add($"Custom rules: {fresh.Count} added to the {mine.Count(l => l.Trim().Length > 0)} here.");
        }

        // rewrites become local records, where they are an address or an alias
        var rewrites = List(filtering.GetValueOrDefault("rewrites")).Concat(List(d.GetValueOrDefault("rewrites"))).Select(Map).OfType<Dictionary<string, object?>>().ToList();
        if (rewrites.Count > 0)
        {
            string records = store.Read(c => c.LocalRecords).TrimEnd();
            int taken = 0;
            foreach (var r in rewrites)
            {
                string domain = (r.GetValueOrDefault("domain") as string ?? "").Trim().ToLowerInvariant(), answer = (r.GetValueOrDefault("answer") as string ?? "").Trim();
                string line = IPAddress.TryParse(answer, out var a) ? $"{a} {domain}" : $"{answer.ToLowerInvariant()} {domain}";
                string with = (records + "\n" + line).Trim();
                if (domain.Length > 0 && answer.Length > 0 && DnsFilter.ParseRecords(with).Error is null) { records = with; taken++; }
            }
            if (taken > 0) dns.SetRecords(records);
            said.Add($"DNS rewrites: {taken} of {rewrites.Count} became local records" + (taken < rewrites.Count ? "; the others (an alias of an alias, or a starred alias) were left out." : "."));
        }

        // the home's policy: blocked services, safe search, parental control as the adult-sites category
        var blocked = Map(filtering.GetValueOrDefault("blocked_services"));
        var ids = Strings(blocked?.GetValueOrDefault("ids")).Concat(Strings(d.GetValueOrDefault("blocked_services"))).Distinct().ToList();
        var known = ids.Select(i => ServiceIds.GetValueOrDefault(i, i)).Where(Services.Known).Distinct().ToList();
        bool safe = True(Map(filtering.GetValueOrDefault("safe_search"))?.GetValueOrDefault("enabled")) || True(d.GetValueOrDefault("safesearch_enabled")) || True(filtering.GetValueOrDefault("safesearch_enabled"));
        bool parental = True(filtering.GetValueOrDefault("parental_enabled")) || True(d.GetValueOrDefault("parental_enabled"));
        if (known.Count > 0 || safe || parental)
        {
            var home = store.Read(c => c.Home);
            var policy = home.With(home.LiftedUntil);
            policy.Services = [.. home.Services.Union(known)];
            policy.SafeSearch = home.SafeSearch || safe;
            policy.Categories = parental ? [.. home.Categories.Union(["adult"])] : home.Categories;
            if (dns.SetPolicy(null, policy) is null)
                said.Add($"For the whole home: {known.Count} blocked service(s)" + (ids.Count > known.Count ? $" ({ids.Count - known.Count} more aren't among the ones here: add them as services of your own)" : "")
                    + (safe ? ", safe search" : "") + (parental ? ", adult sites blocked (AdGuard Home's parental control)" : "") + ".");
        }
        if (True(filtering.GetValueOrDefault("safebrowsing_enabled")) || True(d.GetValueOrDefault("safebrowsing_enabled")))
            said.Add("AdGuard Home's browsing security has no switch here: HaGeZi's Threat Intelligence Feeds list, on by default, does that job.");

        // the names given to devices, where they are known by an address
        int named = 0, others = 0;
        foreach (var client in List(Map(doc.GetValueOrDefault("clients"))?.GetValueOrDefault("persistent")).Select(Map).OfType<Dictionary<string, object?>>())
        {
            string name = client.GetValueOrDefault("name") as string ?? "";
            bool any = false;
            foreach (string id in Strings(client.GetValueOrDefault("ids")))
                if (IPAddress.TryParse(id, out var address) && name.Length is > 0 and <= 60) { dns.Name(address.ToString(), name); any = true; }
            if (any) named++; else others++;
        }
        if (named + others > 0)
            said.Add($"Devices: {named} name(s) taken" + (others > 0 ? $"; {others} known there by MAC address, range or ClientID were left out" : "")
                + ". Their own settings were not: make a profile for them under Blocked services.");
        said.Add("Not brought over: the password, the certificate, DHCP and its leases, the query log and the statistics.");
        return said;
    }

    static bool Reads(string server) { try { return Upstream.Parse(server) is not null; } catch (FormatException) { return false; } }
}
