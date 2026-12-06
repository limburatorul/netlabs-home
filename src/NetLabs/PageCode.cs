using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NetLabs;

/// <summary>
/// Styles and scripts for the pages browsers open (docs/page-scripts-plan.md), run there by Net Labs' extension: what
/// one may be. The same in Net Labs Home (home/PageScripts.cs), which sends them to a home's browsers, and in Net Labs
/// on a PC (<see cref="PageCodeStore"/>), which hands them to that PC's.
/// </summary>
public static class PageCode
{
    public const string Script = "script", Style = "style";
    public const int MaxCode = 512 * 1024, MaxCount = 200;

    static readonly Regex Site = new(@"^(\*|(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*|(\*|https?|file)://(\*|(\*\.)?[a-z0-9.-]+(:\d+)?)?/\S*)$",
                                     RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>A userscript's header lines for a key: "// @match https://example.com/*" gives that address for "match".</summary>
    public static IEnumerable<string> Header(string code, string key)
    {
        int start = code.IndexOf("==UserScript==", StringComparison.Ordinal), end = code.IndexOf("==/UserScript==", StringComparison.Ordinal);
        if (start < 0 || end < start) yield break;
        foreach (string line in code.Substring(start, end - start).Split('\n'))
        {
            string l = line.Trim().TrimStart('/').Trim();
            if (l.StartsWith("@" + key, StringComparison.Ordinal) && l.Length > key.Length + 1 && char.IsWhiteSpace(l[key.Length + 1]))
                yield return l.Substring(key.Length + 1).Trim();
        }
    }

    /// <summary>
    /// What is wrong with one as it was given, in words for the page; null when it can be kept. Tidies it on the way:
    /// the name from the script's own @name when none was given, the sites one a line, each once.
    /// </summary>
    public static string? Problem(string kind, ref string name, string code, ref string sites)
    {
        if (kind is not (Script or Style)) return "It is a script or a style.";
        if (string.IsNullOrWhiteSpace(code)) return "Paste its code.";
        if (Encoding.UTF8.GetByteCount(code) > MaxCode) return "Its code is over 512 KB.";
        // Kept as a style, its code would sit in the page as CSS and never run, with nothing to say why.
        if (kind == Style && code.Contains("==UserScript=="))
            return "That code is a userscript (it has a ==UserScript== header), not a style: choose Script. Where it runs can stay empty: its own @match lines say.";
        name = new string((name ?? "").Trim().Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        if (name.Length == 0 && kind == Script) name = Header(code, "name").FirstOrDefault() ?? "";
        if (name.Length is 0 or > 80) return "Give it a name of up to 80 characters.";

        var lines = (sites ?? "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Distinct().ToList();
        if (lines.Count > 200 || lines.Any(l => l.Length > 300 || !Site.IsMatch(l)))
            return "Where it runs is one site a line: a name like example.com, a pattern like https://*.example.com/*, or * for every site.";
        sites = string.Join("\n", lines);
        if (lines.Count == 0)
        {
            if (kind == Style) return "Say which sites the style is for: a name a line, or * for every site.";
            if (!Header(code, "match").Concat(Header(code, "include")).Any())
                return "Say where the script runs: its own header names no site (no @match line).";
        }
        return null;
    }

    /// <summary>The custom rules' lines that start a scriptlet in a page: AdGuard's way (#%#) and uBlock Origin's (##+js(…)).</summary>
    public static List<string> ScriptletLines(string customRules) =>
        customRules.Split('\n').Select(l => l.Trim()).Where(l => !l.StartsWith("!", StringComparison.Ordinal) && (l.Contains("#%#") || l.Contains("##+js("))).ToList();
}

/// <summary>One style or script as Net Labs keeps it in its settings, which only administrators write: all but its code, a file.</summary>
public sealed class KeptScript
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>"script": a userscript, JavaScript with a ==UserScript== header or without; "style": CSS.</summary>
    public string Kind { get; set; } = PageCode.Script;
    /// <summary>
    /// Where it runs, one per line: a host (example.com, its subdomains too), a match pattern (https://*.example.com/*)
    /// or * for every site. Empty, for a script: what its own @match and @include lines say.
    /// </summary>
    public string Sites { get; set; } = "";
    public bool Enabled { get; set; } = true;
    /// <summary>The SHA-256 of the code's file: a file that doesn't give it isn't the one that was saved, and isn't used.</summary>
    public string Hash { get; set; } = "";
    /// <summary>The file's size in bytes.</summary>
    public int Size { get; set; }
    public DateTime Updated { get; set; }
}

/// <summary>
/// Net Labs' own styles and scripts, for the browsers of the PC it runs on. <paramref name="kept"/> is the settings'
/// list (the caller saves the settings after a change); each one's code is a file in <paramref name="folder"/>, UTF-8.
/// <paramref name="unfit"/> says, before the folder is touched, why it can't be used (null: it can): Net Labs keeps
/// it for administrators alone (Settings.AdminFolder), as Windows lets any user make folders under ProgramData. And
/// the hash in the settings decides what a file is worth: one that doesn't give it isn't the code that was saved.
/// </summary>
public sealed class PageCodeStore(List<KeptScript> kept, string folder, Func<string?>? unfit = null)
{
    static JsonObject No(string error) => new() { ["ok"] = false, ["error"] = error };

    string FileOf(KeptScript s) => Path.Combine(folder, s.Id + ".txt");

    static string HashOf(byte[] bytes)
    {
        using var sha = SHA256.Create();
        return string.Concat(sha.ComputeHash(bytes).Select(b => b.ToString("x2")));
    }

    /// <summary>One's code as its file has it, or null when the file is gone or isn't what was saved.</summary>
    public byte[]? Bytes(KeptScript s)
    {
        if (unfit?.Invoke() is not null) return null;
        try { return File.ReadAllBytes(FileOf(s)) is { } bytes && HashOf(bytes) == s.Hash ? bytes : null; }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>One's code, for the window to edit: null as <see cref="Bytes"/>, or when there is no such one.</summary>
    public string? Code(string? id) => kept.FirstOrDefault(k => k.Id == id) is { } s && Bytes(s) is { } bytes ? Encoding.UTF8.GetString(bytes) : null;

    /// <summary>
    /// Adds one (<paramref name="id"/> null) or changes it. Null when done, else what is wrong, in words for the page.
    /// </summary>
    public string? Save(string? id, string kind, string name, string sites, string code, bool enabled, DateTime now)
    {
        var s = id is null ? null : kept.FirstOrDefault(k => k.Id == id);
        if (id is not null && s is null) return "It isn't there any more.";
        if (PageCode.Problem(kind, ref name, code, ref sites) is { } problem) return problem;
        if (s is null && kept.Count >= PageCode.MaxCount) return "Up to 200 styles and scripts.";
        var made = s ?? new KeptScript { Id = Guid.NewGuid().ToString("N").Substring(0, 12) };
        byte[] bytes = new UTF8Encoding(false).GetBytes(code);
        if (unfit?.Invoke() is { } why) return $"Couldn't keep its code: {why}";
        try
        {
            Directory.CreateDirectory(folder);
            // Written whole beside it first: a disk that fills up leaves the code that was there.
            string file = FileOf(made), fresh = file + ".new";
            File.WriteAllBytes(fresh, bytes);
            File.Delete(file);
            File.Move(fresh, file);
        }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return $"Couldn't keep its code: {x.Message}"; }
        if (s is null) kept.Add(made);
        (made.Name, made.Kind, made.Sites, made.Enabled, made.Hash, made.Size, made.Updated) = (name, kind, sites, enabled, HashOf(bytes), bytes.Length, now);
        return null;
    }

    /// <summary>Turns one on or off; false when there is no such one.</summary>
    public bool Set(string? id, bool enabled)
    {
        if (kept.FirstOrDefault(k => k.Id == id) is not { } s) return false;
        s.Enabled = enabled;
        return true;
    }

    public bool Remove(string? id)
    {
        if (kept.FirstOrDefault(k => k.Id == id) is not { } s) return false;
        kept.Remove(s);
        if (unfit?.Invoke() is not null) return true;   // not Net Labs' folder: nothing in it is touched
        try { File.Delete(FileOf(s)); } catch (Exception x) when (x is IOException or UnauthorizedAccessException) { }   // left behind: nothing names it any more
        return true;
    }

    /// <summary>
    /// What the browser's extension is told (its op "scripts"): the scriptlet rules among the custom rules, and the
    /// styles and scripts that are on, without their code. The extension asks for the code of those whose hash it
    /// doesn't have (<see cref="CodeFor"/>).
    /// </summary>
    public JsonObject ForBrowser(string customRules) => new()
    {
        ["ok"] = true, ["v"] = 1,
        ["rules"] = new JsonArray([.. PageCode.ScriptletLines(customRules).Select(l => (JsonNode)l)]),
        ["scripts"] = new JsonArray([.. kept.Where(s => s.Enabled).Select(s => (JsonNode)new JsonObject
        {
            ["id"] = s.Id, ["name"] = s.Name, ["kind"] = s.Kind, ["sites"] = s.Sites, ["hash"] = s.Hash, ["size"] = s.Size,
        })]),
    };

    /// <summary>
    /// One's code (the extension's op "script"), its file's bytes as base64: 512 KB at most (<see cref="PageCode.MaxCode"/>),
    /// so under the 1 MB Chrome takes from a native messaging host, which JSON's own writing of a text might not be.
    /// </summary>
    public JsonObject CodeFor(string? id)
    {
        if (kept.FirstOrDefault(k => k.Id == id && k.Enabled) is not { } s) return No("Net Labs has no such style or script turned on.");
        if (Bytes(s) is not { } bytes) return No($"The code of \"{s.Name}\" isn't in Net Labs' folder as it was saved: open it in Net Labs, on the Page scripts page, and save it again.");
        return new JsonObject { ["ok"] = true, ["data"] = Convert.ToBase64String(bytes) };
    }
}
