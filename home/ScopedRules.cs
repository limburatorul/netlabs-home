using System.Net;
using System.Net.Sockets;
using NetLabs;

namespace NetLabsHome;

/// <summary>
/// The custom rules that say more than "block" or "allow" for everyone, in AdGuard Home's syntax:
///
///   ||name^$client=192.168.1.20|'Kids tablet'    only for those devices (an address, a range, a name given here; ~ for "all but")
///   ||name^$dnstype=AAAA                          only for that kind of query (~A: all but A)
///   ||name^$denyallow=cdn.name|img.name           the name and what is under it, but not those
///   ||name^$dnsrewrite=192.168.1.10               answered with that address (or a name: an alias); also the long forms
///                                                 NOERROR;A;1.2.3.4, NOERROR;AAAA;…, NOERROR;CNAME;name, NXDOMAIN;;, REFUSED;;
///
/// with @@ in front to allow, and $important beside them. They are few, so each is tried in turn; the plain rules stay
/// with <see cref="Rules"/>. A line with a modifier not known here is left to Rules, which skips it.
/// </summary>
public sealed class ScopedRules
{
    public sealed record Rewrite(byte Rcode, IPAddress[] Addresses, string? Target);
    /// <summary>What the rules say of a query: allowed whatever the lists say, blocked, or answered their own way.</summary>
    public sealed record Decision(bool Allow, Rewrite? Rewrite);

    sealed record Rule(Rules Match, bool Allow, bool Important, List<string> Clients, List<string> NotClients, List<string> Types, List<string> NotTypes,
        List<string> DenyAllow, Rewrite? Rewrite);

    readonly List<Rule> rules = [];
    public int Count => rules.Count;
    /// <summary>Some rule names a device by the name given to it here, so the names must be looked up.</summary>
    public bool NeedsNames { get; private set; }

    static readonly string[] Ours = ["client", "dnstype", "denyallow", "dnsrewrite"];

    /// <summary>The scoped rules of the custom rules, and the text left for the plain ones.</summary>
    public static (ScopedRules Scoped, string Plain) Parse(string text)
    {
        var scoped = new ScopedRules();
        var rest = new List<string>();
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] is '!' or '#' || !line.Contains('$') || scoped.Read(line) is not { } rule) { rest.Add(raw); continue; }
            scoped.rules.Add(rule);
        }
        return (scoped, string.Join('\n', rest));
    }

    Rule? Read(string line)
    {
        bool allow = line.StartsWith("@@", StringComparison.Ordinal);
        if (allow) line = line[2..];
        int at = line.LastIndexOf('$');
        if (at <= 0 || (line[0] == '/' && line.LastIndexOf('/') > at)) return null;   // a regular expression's own $
        string pattern = line[..at];
        var clients = new List<string>(); var notClients = new List<string>(); var types = new List<string>(); var notTypes = new List<string>();
        var denyAllow = new List<string>();
        Rewrite? rewrite = null;
        bool important = false, any = false;
        foreach (string part in Split(line[(at + 1)..], ','))
        {
            int eq = part.IndexOf('=');
            string key = (eq < 0 ? part : part[..eq]).Trim().ToLowerInvariant(), value = eq < 0 ? "" : part[(eq + 1)..].Trim();
            if (key == "important") { important = true; continue; }
            if (!Ours.Contains(key) || value.Length == 0) return null;
            any = true;
            switch (key)
            {
                case "client":
                    foreach (string c in Split(value, '|'))
                    {
                        bool not = c.StartsWith('~');
                        string who = (not ? c[1..] : c).Trim().Trim('\'', '"');
                        if (who.Length == 0) return null;
                        if (!IPAddress.TryParse(who, out _) && !IPNetwork.TryParse(who, out _)) NeedsNames = true;
                        (not ? notClients : clients).Add(who);
                    }
                    break;
                case "dnstype":
                    foreach (string t in value.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        (t.StartsWith('~') ? notTypes : types).Add(t.TrimStart('~').ToUpperInvariant());
                    break;
                case "denyallow":
                    denyAllow.AddRange(value.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(d => d.Trim('.').ToLowerInvariant()));
                    break;
                case "dnsrewrite":
                    if (allow || (rewrite = ReadRewrite(value)) is null) return null;
                    break;
            }
        }
        if (!any) return null;
        var match = new Rules();
        match.Add(pattern, "");
        return match.Count == 1 ? new(match, allow, important, clients, notClients, types, notTypes, denyAllow, rewrite) : null;
    }

    static Rewrite? ReadRewrite(string value)
    {
        string[] parts = value.Split(';');
        if (parts.Length == 1)
            return IPAddress.TryParse(value, out var a) ? new(0, [a], null) : IsName(value) ? new(0, [], value.Trim('.').ToLowerInvariant()) : null;
        if (parts.Length != 3) return null;
        string code = parts[0].Trim().ToUpperInvariant(), type = parts[1].Trim().ToUpperInvariant(), data = parts[2].Trim();
        return code switch
        {
            "NXDOMAIN" => new(DnsPacket.NxDomain, [], null),
            "REFUSED" => new(DnsPacket.Refused, [], null),
            "NOERROR" when type is "A" or "AAAA" && IPAddress.TryParse(data, out var a)
                && a.AddressFamily == (type == "A" ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6) => new(0, [a], null),
            "NOERROR" when type == "CNAME" && IsName(data) => new(0, [], data.Trim('.').ToLowerInvariant()),
            _ => null,
        };
    }

    static bool IsName(string s) => s.Length is > 0 and <= 253 && s.Contains('.') && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');

    // split on a separator, but not inside quotes: a device's name may hold a comma or a bar
    static List<string> Split(string text, char separator)
    {
        var parts = new List<string>();
        int start = 0; char quote = '\0';
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (quote != '\0') { if (c == quote) quote = '\0'; }
            else if (c is '\'' or '"') quote = c;
            else if (c == separator) { parts.Add(text[start..i]); start = i + 1; }
        }
        parts.Add(text[start..]);
        return parts.Select(p => p.Trim()).Where(p => p.Length > 0).ToList();
    }

    /// <summary>
    /// What these rules say of a query from a device, or null when none of them is about it. In AdGuard Home's order:
    /// an important allow, an important block or answer, an allow, a block or answer.
    /// </summary>
    public Decision? Decide(string name, string type, IPAddress? client, Func<string?> clientName)
    {
        Rule? allowNow = null, blockNow = null, allow = null, block = null;
        string? given = null; bool asked = false;
        foreach (var r in rules)
        {
            if (r.Match.Blocker(name) is null) continue;
            if (r.Types.Count > 0 && !r.Types.Contains(type)) continue;
            if (r.NotTypes.Contains(type)) continue;
            if (r.DenyAllow.Any(d => name == d || name.EndsWith("." + d, StringComparison.Ordinal))) continue;
            if (r.Clients.Count > 0 || r.NotClients.Count > 0)
            {
                bool Is(string who) => client is not null && (IPAddress.TryParse(who, out var one) ? one.Equals(client)
                    : IPNetwork.TryParse(who, out var range) ? range.Contains(client)
                    : string.Equals(who, asked ? given : (given = Ask()), StringComparison.OrdinalIgnoreCase));
                string? Ask() { asked = true; return clientName(); }
                if (r.Clients.Count > 0 && !r.Clients.Any(Is)) continue;
                if (r.NotClients.Any(Is)) continue;
            }
            if (r.Allow) { if (r.Important) allowNow ??= r; else allow ??= r; }
            else if (r.Important) blockNow ??= r; else block ??= r;
        }
        var won = allowNow ?? blockNow ?? allow ?? block;
        return won is null ? null : new(won.Allow, won.Rewrite);
    }
}
