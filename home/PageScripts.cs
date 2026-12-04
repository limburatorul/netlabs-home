using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NetLabsHome;

/// <summary>
/// A style or a script for the pages the home's browsers open (docs/page-scripts-plan.md): kept here, sent to every
/// browser at home that has Net Labs' extension and this server's address in it, by the profile its device is in.
/// </summary>
public sealed class PageScript
{
    public const string Script = "script", Style = "style";
    /// <summary>In <see cref="Profiles"/>: the devices that are in no profile.</summary>
    public const string Home = "home";

    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>"script": a userscript, JavaScript with a ==UserScript== header or without; "style": CSS.</summary>
    public string Kind { get; set; } = Script;
    public string Code { get; set; } = "";
    /// <summary>
    /// Where it runs, one per line: a host (example.com, its subdomains too), a match pattern (https://*.example.com/*)
    /// or * for every site. Empty, for a script: what its own @match and @include lines say.
    /// </summary>
    public string Sites { get; set; } = "";
    public bool Enabled { get; set; } = true;
    /// <summary>The profiles whose devices get it, by id ("home": the devices in none); empty: every device.</summary>
    public List<string> Profiles { get; set; } = [];
    public DateTime Updated { get; set; }
}

public static partial class PageScripts
{
    public const int MaxCode = 512 * 1024, MaxCount = 200;

    [GeneratedRegex(@"^(\*|(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*|(\*|https?|file)://(\*|(\*\.)?[a-z0-9.-]+(:\d+)?)?/\S*)$", RegexOptions.IgnoreCase)]
    private static partial Regex Site();

    /// <summary>A userscript's header lines for a key: "// @match https://example.com/*" gives that address for "match".</summary>
    public static IEnumerable<string> Header(string code, string key)
    {
        int start = code.IndexOf("==UserScript==", StringComparison.Ordinal), end = code.IndexOf("==/UserScript==", StringComparison.Ordinal);
        if (start < 0 || end < start) yield break;
        foreach (string line in code[start..end].Split('\n'))
        {
            string l = line.Trim().TrimStart('/').Trim();
            if (l.StartsWith("@" + key, StringComparison.Ordinal) && l.Length > key.Length + 1 && char.IsWhiteSpace(l[key.Length + 1]))
                yield return l[(key.Length + 1)..].Trim();
        }
    }

    /// <summary>
    /// What is wrong with one as it was sent, in words for the page; null when it can be kept. Tidies it on the way:
    /// the name from the script's own @name when none was given, the sites one a line, the profiles once each.
    /// </summary>
    public static string? Problem(PageScript s, IEnumerable<string> profiles)
    {
        if (s.Kind is not (PageScript.Script or PageScript.Style)) return "It is a script or a style.";
        if (string.IsNullOrWhiteSpace(s.Code)) return "Paste its code.";
        if (Encoding.UTF8.GetByteCount(s.Code) > MaxCode) return "Its code is over 512 KB.";
        s.Name = string.Concat((s.Name ?? "").Trim().Select(c => char.IsControl(c) ? ' ' : c));
        if (s.Name.Length == 0 && s.Kind == PageScript.Script) s.Name = Header(s.Code, "name").FirstOrDefault() ?? "";
        if (s.Name.Length is 0 or > 80) return "Give it a name of up to 80 characters.";

        var sites = (s.Sites ?? "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Distinct().ToList();
        if (sites.Count > 200 || sites.Any(l => l.Length > 300 || !Site().IsMatch(l)))
            return "Where it runs is one site a line: a name like example.com, a pattern like https://*.example.com/*, or * for every site.";
        s.Sites = string.Join('\n', sites);
        if (sites.Count == 0)
        {
            if (s.Kind == PageScript.Style) return "Say which sites the style is for: a name a line, or * for every site.";
            if (!Header(s.Code, "match").Concat(Header(s.Code, "include")).Any())
                return "Say where the script runs: its own header names no site (no @match line).";
        }

        var known = profiles.Append(PageScript.Home).ToHashSet();
        s.Profiles = (s.Profiles ?? []).Distinct().ToList();
        if (s.Profiles.Any(p => !known.Contains(p))) return "No such profile.";
        return null;
    }

    /// <summary>The custom rules' lines that are for the browsers, not for DNS: what is hidden in pages (##) and scriptlets (#%#).</summary>
    public static List<string> BrowserRules(string customRules) =>
        customRules.Split('\n').Select(l => l.Trim()).Where(l => l.Contains("##") || l.Contains("#@#") || l.Contains("#?#") || l.Contains("#$#") || l.Contains("#%#")).ToList();

    /// <summary>
    /// What a device gets, as the text that is signed: the rules for the browsers, and the styles and scripts turned on
    /// for its profile (null: it is in none). Read under the settings' lock.
    /// </summary>
    public static string For(Config c, string? profile, string device, DateTime now)
    {
        string group = profile ?? PageScript.Home;
        return JsonSerializer.Serialize(new
        {
            v = 1,
            issued = new DateTimeOffset(now.ToUniversalTime()).ToUnixTimeSeconds(),
            device,
            profile = profile is null ? null : c.Profiles.FirstOrDefault(p => p.Id == profile)?.Name,
            rules = BrowserRules(c.CustomRules),
            scripts = c.Scripts.Where(s => s.Enabled && (s.Profiles.Count == 0 || s.Profiles.Contains(group)))
                .Select(s => new { id = s.Id, name = s.Name, kind = s.Kind, sites = s.Sites, code = s.Code }),
        });
    }
}

/// <summary>
/// This server's signature on what it sends the browsers. A script runs in every page it matches, and the page is
/// plain http on most home networks: without it, whoever can change an answer on the way puts code in the family's
/// browsers. ECDSA P-256, the key made at the first start and kept in the data folder (not in the settings, so not
/// in a backup: a restored or a following server signs with its own). The extension keeps the first key it sees for
/// a server and takes no answer signed by another.
/// </summary>
public sealed class ScriptSigner
{
    readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>The public key (SubjectPublicKeyInfo, base64), as the browser's crypto reads it.</summary>
    public string PublicKey { get; }
    /// <summary>The public key's SHA-256, its first 16 hex digits in fours: what a person compares.</summary>
    public string Fingerprint { get; }

    public ScriptSigner(string folder)
    {
        string file = Path.Combine(folder, "scripts-key.pem");
        if (File.Exists(file)) key.ImportFromPem(File.ReadAllText(file));
        else
        {
            File.WriteAllText(file, key.ExportPkcs8PrivateKeyPem());
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        PublicKey = Convert.ToBase64String(spki);
        string hex = Convert.ToHexStringLower(SHA256.HashData(spki))[..16];
        Fingerprint = string.Join(' ', Enumerable.Range(0, 4).Select(i => hex.Substring(i * 4, 4)));
    }

    /// <summary>The signature of a text's UTF-8 bytes (r and s side by side, base64), as WebCrypto's ECDSA verifies it.</summary>
    public string Sign(string text) =>
        Convert.ToBase64String(key.SignData(Encoding.UTF8.GetBytes(text), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    /// <summary>True when the signature is this key's on that text (the self-test's check of what the browsers do).</summary>
    public static bool Verify(string publicKey, string text, string signature)
    {
        using var k = ECDsa.Create();
        k.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKey), out _);
        return k.VerifyData(Encoding.UTF8.GetBytes(text), Convert.FromBase64String(signature), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }
}
