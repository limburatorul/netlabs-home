using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace NetLabsHome;

/// <summary>How the filter asks and answers, and the checks it makes of its own.</summary>
public sealed class DnsOptions
{
    /// <summary>Every upstream asked at once, the first answer taken: faster, and each server then sees every name.</summary>
    public bool Race { get; set; }
    /// <summary>A kept answer past its time is given at once and asked again behind (for up to 12 hours).</summary>
    public bool ServeStale { get; set; }
    /// <summary>Servers asked only when no upstream answers, in order.</summary>
    public List<string> Fallback { get; set; } = [];
    /// <summary>A blocked name is answered 0 with 0.0.0.0 and ::, 1 with "no such name", 2 with "refused", 3 with this server's address, where a page says why (BlockPage).</summary>
    public int BlockMode { get; set; }
    /// <summary>An answer that points a public name at an address of the home network is blocked (DNS rebinding).</summary>
    public bool Rebinding { get; set; }
    /// <summary>Names written to pass for others (аррӏе.com) are blocked.</summary>
    public bool LookAlikes { get; set; } = true;
    /// <summary>Once a day, the version in Net Labs Home's own package repository is read, to say when a newer one is out.</summary>
    public bool VersionCheck { get; set; } = true;
}

public static class Protection
{
    public const string RebindingList = "DNS rebinding protection", LookAlikeList = "Look-alike name";

    static readonly IPNetwork[] Private =
    [
        IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.168.0.0/16"), IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"), IPNetwork.Parse("::1/128"), IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fe80::/10"),
    ];

    /// <summary>An address of a home network or of the machine itself: what a name on the internet has no business answering with.</summary>
    public static bool IsPrivate(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        return Private.Any(n => n.Contains(a));
    }

    // Cyrillic letters drawn like Latin ones: а е о р с у х і ј ѕ һ ԁ ԛ ԝ ӏ
    const string LatinLooking = "аеорсухіјѕһԁԛԝӏ";
    static readonly IdnMapping Idn = new();

    /// <summary>
    /// A name made to pass for another: a label that mixes Latin letters with Cyrillic or Greek ones (pаypal, with a
    /// Cyrillic а), or, under an ASCII ending such as .com, a label written wholly in Cyrillic letters that are drawn
    /// like Latin ones (аррӏе.com). A name honestly in another script (пример.рф, münchen.de) is not one.
    /// </summary>
    public static bool LookAlike(string name)
    {
        if (!name.Contains("xn--", StringComparison.Ordinal)) return false;
        string[] labels = name.Split('.');
        bool asciiEnding = !labels[^1].StartsWith("xn--", StringComparison.Ordinal);
        foreach (string label in labels)
        {
            if (!label.StartsWith("xn--", StringComparison.Ordinal)) continue;
            string text;
            try { text = Idn.GetUnicode(label); } catch (ArgumentException) { continue; }
            bool latin = false, other = false, allLatinLooking = true;
            foreach (char c in text)
            {
                if (c is >= 'Ѐ' and <= 'ԯ' || c is >= 'Ͱ' and <= 'Ͽ') { other = true; if (!LatinLooking.Contains(c)) allLatinLooking = false; }
                else if (char.IsLetter(c)) { latin = true; allLatinLooking = false; }
            }
            if ((latin && other) || (other && allLatinLooking && asciiEnding)) return true;
        }
        return false;
    }
}
