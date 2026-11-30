using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace NetLabsHome;

/// <summary>
/// Hours of the week: from one time to another on the days chosen (0 is Sunday). From later than To runs over
/// midnight, and counts for the day it starts on; the same time twice is the whole day.
/// ponytail: one stretch per rule; a list of them when a home needs different hours for school days and weekends
/// </summary>
public sealed class Hours
{
    public string From { get; set; } = "22:00";
    public string To { get; set; } = "07:00";
    public List<int> Days { get; set; } = [0, 1, 2, 3, 4, 5, 6];

    static bool Time(string? text, out TimeOnly time) => TimeOnly.TryParseExact(text, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out time);

    public bool Reads => Time(From, out _) && Time(To, out _) && Days is { Count: <= 7 } && Days.All(d => d is >= 0 and <= 6);

    public bool Covers(DateTime now)
    {
        if (!Time(From, out var from) || !Time(To, out var to)) return false;
        var t = TimeOnly.FromDateTime(now);
        int today = (int)now.DayOfWeek, yesterday = (today + 6) % 7;
        if (from < to) return t >= from && t < to && Days.Contains(today);
        return (t >= from && Days.Contains(today)) || (t < to && Days.Contains(yesterday));
    }
}

/// <summary>What a device may reach, besides what the filter lists block: the home's, or a profile's in its place.</summary>
public sealed class Policy
{
    /// <summary>The filter lists and custom rules apply (a profile can turn them off for its devices).</summary>
    public bool Lists { get; set; } = true;
    /// <summary>Search engines and YouTube answered with their safe-search addresses.</summary>
    public bool SafeSearch { get; set; }
    /// <summary>The services blocked, by <see cref="Services"/>' ids.</summary>
    public List<string> Services { get; set; } = [];
    /// <summary>The kinds of sites blocked, by <see cref="Categories"/>' ids: each is a list kept up to date for it.</summary>
    public List<string> Categories { get; set; } = [];
    /// <summary>When there are any, the services are blocked only in these hours; always otherwise.</summary>
    public List<Hours> ServiceHours { get; set; } = [];
    /// <summary>Hours without internet: every name is blocked in them.</summary>
    public List<Hours> Offline { get; set; } = [];
    /// <summary>The filter lists kept for the profiles that pick them (Filters: "for the profiles that choose it"), by address.</summary>
    public List<string> OwnLists { get; set; } = [];
    /// <summary>Upstream servers of this profile's own, in place of everyone's (a family resolver for the children): none, everyone's.</summary>
    public List<string> Upstreams { get; set; } = [];
    /// <summary>Minutes a day for a service, by its id: past them it is blocked until midnight. An estimate (see Usage).</summary>
    public Dictionary<string, int> Limits { get; set; } = [];
    /// <summary>The services and the hours without internet lifted until then ("half an hour more"); the lists stay.</summary>
    public DateTime? LiftedUntil { get; set; }
    /// <summary>Whose this is, for the day's usage: "home", or the profile's id. Set when the policies are read, not kept.</summary>
    [System.Text.Json.Serialization.JsonIgnore] public string Key { get; set; } = "home";

    /// <summary>A copy with the lifting changed: the DNS path reads the policy it has without a lock, so it is swapped, not changed.</summary>
    public Policy With(DateTime? until)
    {
        var copy = (Policy)MemberwiseClone();
        copy.LiftedUntil = until;
        return copy;
    }

    /// <summary>Null when it reads, else what is wrong with it; the services known are this server's, or a backup's own.</summary>
    public string? Problem(Func<string, bool>? known = null) =>
        Services is not { Count: <= 1000 } || Services.Any(s => s is null || !(known ?? NetLabsHome.Services.Known)(s)) ? "A blocked service isn't one this server knows."
        : Categories is not { Count: <= 20 } || Categories.Any(c => c is null || !NetLabsHome.Categories.All.Any(k => k.Id == c)) ? "A blocked category isn't one this server knows."
        : Limits is not { Count: <= 100 } || Limits.Any(l => !(known ?? NetLabsHome.Services.Known)(l.Key) || l.Value is < 1 or > 1440) ? "A daily limit is for a service this server knows, from 1 to 1440 minutes."
        : OwnLists is not { Count: <= 200 } || OwnLists.Any(l => l is not { Length: > 0 and <= 2000 }) ? "The profile's lists don't read."
        : Upstreams is not { Count: <= 4 } || Upstreams.Any(u => !ReadsAsUpstream(u)) ? "The profile's upstream servers: up to 4, each an address, tls://… or https://…."
        : ServiceHours is not { Count: <= 20 } || Offline is not { Count: <= 20 } || ServiceHours.Concat(Offline).Any(h => h is not { Reads: true })
            ? "Hours are two times like 22:00 and 07:00, and days of the week; up to 20 of them."
        : null;

    static bool ReadsAsUpstream(string? text)
    {
        try { return text is not null && NetLabs.Upstream.Parse(text) is not null; } catch (FormatException) { return false; }
    }

    public const string OfflineList = "Hours without internet";

    /// <summary>What blocks the name for this device now, besides the lists: its hours without internet, or a blocked service.</summary>
    public string? Blocker(string name, DateTime now) =>
        LiftedUntil > now ? null
        : Offline.Any(h => h.Covers(now)) ? OfflineList
        : Services.Count > 0 && NetLabsHome.Services.Of(name) is { } s && Services.Contains(s.Id) && (ServiceHours.Count == 0 || ServiceHours.Any(h => h.Covers(now))) ? "Blocked service: " + s.Name
        : null;
}

/// <summary>
/// Kinds of sites a home or a profile can block as a whole, each by a list made for it (HaGeZi's, in AdGuard's
/// syntax), downloaded when first used and again once a day.
/// </summary>
public static class Categories
{
    public sealed record Category(string Id, string Name, string Source);
    const string HaGeZi = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/";
    public static readonly Category[] All =
    [
        new("adult", "Adult sites", HaGeZi + "nsfw.txt"),
        new("gambling", "Gambling", HaGeZi + "gambling.txt"),
        new("bypass", "Ways around the filter (VPN, proxy, Tor, other DNS)", HaGeZi + "doh-vpn-proxy-bypass.txt"),
        new("piracy", "Piracy", HaGeZi + "anti.piracy.txt"),
        new("dating", "Dating", "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/dating/domains"),
        new("drugs", "Drugs", "https://blocklistproject.github.io/Lists/alt-version/drugs-nl.txt"),
        new("scams", "Scams", "https://blocklistproject.github.io/Lists/alt-version/scam-nl.txt"),
    ];

    /// <summary>Lists ready to add to the filter lists with one pick: the devices' own telemetry, by maker, and a few well known ones.</summary>
    public static readonly (string Name, string Source)[] Ready =
    [
        ("Windows and Office telemetry (HaGeZi)", HaGeZi + "native.winoffice.txt"),
        ("Apple telemetry (HaGeZi)", HaGeZi + "native.apple.txt"),
        ("Samsung telemetry (HaGeZi)", HaGeZi + "native.samsung.txt"),
        ("Xiaomi telemetry (HaGeZi)", HaGeZi + "native.xiaomi.txt"),
        ("Huawei telemetry (HaGeZi)", HaGeZi + "native.huawei.txt"),
        ("Amazon devices telemetry (HaGeZi)", HaGeZi + "native.amazon.txt"),
        ("LG webOS TVs telemetry (HaGeZi)", HaGeZi + "native.lgwebos.txt"),
        ("Roku telemetry (HaGeZi)", HaGeZi + "native.roku.txt"),
        ("TikTok's own tracking (HaGeZi)", HaGeZi + "native.tiktok.txt"),
        ("Link shorteners (HaGeZi)", HaGeZi + "urlshortener.txt"),
        ("OISD big", "https://big.oisd.nl"),
        ("Steven Black's hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
    ];
}

/// <summary>A set of devices with a policy of their own in place of the home's: "Kids", "Guests", or one device.</summary>
public sealed class Profile
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public Policy Policy { get; set; } = new();
}

/// <summary>A service of the home's own, beside the ones Net Labs Home knows: a name and its domains.</summary>
public sealed class CustomService
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public List<string> Domains { get; set; } = [];
}

/// <summary>
/// The home's policy and the profiles', as the DNS path reads them: never changed, swapped whole. A device is in a
/// profile by its MAC address when this server knows it (it does on its own network), else by its IP address.
/// </summary>
public sealed class Policies(Policy home, Dictionary<string, Policy> byProfile, Dictionary<string, string> devices)
{
    public Policy For(string? mac, string? address) =>
        (mac is not null && devices.TryGetValue(mac, out var id)) || (address is not null && devices.TryGetValue(address, out id)) ? Profile(id) : home;
    public Policy Profile(string id) => byProfile.GetValueOrDefault(id, home);

    public static Policies Of(Config c)
    {
        c.Home.Key = "home";
        foreach (var p in c.Profiles) p.Policy.Key = p.Id;
        return new(c.Home, c.Profiles.ToDictionary(p => p.Id, p => p.Policy), new(c.Devices));
    }
}

/// <summary>
/// The services a home can block by name, each with the domains it lives on (a name and all under it). Written by
/// hand from the services' own sites and apps: an app may reach its service by names not here, and a service on a
/// shared network (a CDN) can't be told apart by name at all.
/// </summary>
public static class Services
{
    public sealed record Service(string Id, string Name, string Group, string[] Domains);

    static Service S(string group, string id, string name, string domains) => new(id, name, group, domains.Split(' '));

    public static readonly Service[] BuiltIn =
    [
        S("Social networks", "facebook", "Facebook", "facebook.com fb.com fbcdn.net facebook.net fbsbx.com messenger.com m.me fb.me"),
        S("Social networks", "instagram", "Instagram", "instagram.com cdninstagram.com ig.me"),
        S("Social networks", "threads", "Threads", "threads.net threads.com"),
        S("Social networks", "tiktok", "TikTok", "tiktok.com tiktokcdn.com tiktokcdn-us.com tiktokv.com tiktokv.us musical.ly muscdn.com byteoversea.com ibytedtos.com ttwstatic.com tiktokw.us"),
        S("Social networks", "x", "X (Twitter)", "x.com twitter.com t.co twimg.com"),
        S("Social networks", "snapchat", "Snapchat", "snapchat.com sc-cdn.net sc-static.net sc-gw.com sc-prod.net snapkit.co snap-dev.net"),
        S("Social networks", "reddit", "Reddit", "reddit.com redd.it redditstatic.com redditmedia.com"),
        S("Social networks", "pinterest", "Pinterest", "pinterest.com pinimg.com pin.it"),
        S("Social networks", "linkedin", "LinkedIn", "linkedin.com licdn.com lnkd.in"),
        S("Social networks", "bluesky", "Bluesky", "bsky.app bsky.social"),
        S("Social networks", "tumblr", "Tumblr", "tumblr.com"),
        S("Social networks", "vk", "VK", "vk.com vk.ru userapi.com vk-cdn.net vkuser.net"),
        S("Social networks", "9gag", "9GAG", "9gag.com 9cache.com"),

        S("Messaging", "whatsapp", "WhatsApp", "whatsapp.com whatsapp.net wa.me"),
        S("Messaging", "telegram", "Telegram", "telegram.org t.me telegram.me tdesktop.com telegra.ph telesco.pe"),
        S("Messaging", "discord", "Discord", "discord.com discord.gg discordapp.com discordapp.net discord.media discordcdn.com"),
        S("Messaging", "signal", "Signal", "signal.org whispersystems.org signal.art"),
        S("Messaging", "viber", "Viber", "viber.com"),
        S("Messaging", "skype", "Skype", "skype.com skypeassets.com"),
        S("Messaging", "wechat", "WeChat", "wechat.com weixin.qq.com wx.qq.com"),

        S("Video and music", "youtube", "YouTube", "youtube.com youtu.be yt.be ytimg.com googlevideo.com youtube-nocookie.com youtubekids.com youtubei.googleapis.com youtube.googleapis.com"),
        S("Video and music", "netflix", "Netflix", "netflix.com netflix.net nflxvideo.net nflximg.net nflximg.com nflxext.com nflxso.net"),
        S("Video and music", "twitch", "Twitch", "twitch.tv ttvnw.net jtvnw.net twitchcdn.net twitchsvc.net"),
        S("Video and music", "disneyplus", "Disney+", "disneyplus.com disney-plus.net dssott.com bamgrid.com disneystreaming.com"),
        S("Video and music", "primevideo", "Prime Video", "primevideo.com amazonvideo.com aiv-cdn.net aiv-delivery.net pv-cdn.net"),
        S("Video and music", "max", "Max (HBO)", "max.com hbomax.com hbo.com"),
        S("Video and music", "spotify", "Spotify", "spotify.com spotify.net scdn.co spotifycdn.com pscdn.co spoti.fi"),
        S("Video and music", "vimeo", "Vimeo", "vimeo.com vimeocdn.com"),
        S("Video and music", "dailymotion", "Dailymotion", "dailymotion.com dmcdn.net dai.ly"),
        S("Video and music", "kick", "Kick", "kick.com"),

        S("Gaming", "steam", "Steam", "steampowered.com steamcommunity.com steamstatic.com steamcontent.com steamusercontent.com steamgames.com steamserver.net"),
        S("Gaming", "epicgames", "Epic Games and Fortnite", "epicgames.com epicgames.dev fortnite.com unrealengine.com"),
        S("Gaming", "roblox", "Roblox", "roblox.com rbxcdn.com rbx.com"),
        S("Gaming", "minecraft", "Minecraft", "minecraft.net mojang.com minecraftservices.com minecraft-services.net"),
        S("Gaming", "xbox", "Xbox Live", "xbox.com xboxlive.com xboxservices.com gamepass.com"),
        S("Gaming", "playstation", "PlayStation", "playstation.com playstation.net sonyentertainmentnetwork.com"),
        S("Gaming", "nintendo", "Nintendo", "nintendo.com nintendo.net nintendo.co.jp nintendo-europe.com nintendoswitch.com"),
        S("Gaming", "riot", "Riot Games (League of Legends, Valorant)", "riotgames.com leagueoflegends.com playvalorant.com riotcdn.net pvp.net lolesports.com"),
        S("Gaming", "blizzard", "Blizzard and Battle.net", "blizzard.com battle.net battlenet.com blz-contentstack.com"),
        S("Gaming", "ea", "Electronic Arts", "ea.com origin.com tnt-ea.com"),
        S("Gaming", "ubisoft", "Ubisoft", "ubisoft.com ubi.com ubisoftconnect.com uplay.com"),
        S("Gaming", "gog", "GOG", "gog.com gog-statics.com"),
        S("Gaming", "rockstar", "Rockstar Games", "rockstargames.com"),
        S("Gaming", "supercell", "Supercell (Brawl Stars, Clash)", "supercell.com brawlstars.com clashofclans.com clashroyale.com"),

        S("Artificial intelligence", "chatgpt", "ChatGPT", "chatgpt.com openai.com oaistatic.com oaiusercontent.com"),
        S("Artificial intelligence", "claude", "Claude", "claude.ai anthropic.com claudeusercontent.com"),
        S("Artificial intelligence", "gemini", "Gemini", "gemini.google.com bard.google.com"),
        S("Artificial intelligence", "copilot", "Copilot", "copilot.microsoft.com"),
        S("Artificial intelligence", "deepseek", "DeepSeek", "deepseek.com"),
        S("Artificial intelligence", "grok", "Grok", "grok.com x.ai"),
        S("Artificial intelligence", "perplexity", "Perplexity", "perplexity.ai"),
        S("Artificial intelligence", "metaai", "Meta AI", "meta.ai"),

        S("Shopping", "amazon", "Amazon", "amazon.com amazon.co.uk amazon.de amazon.fr amazon.it amazon.es amazon.nl amazon.pl amazon.se amazon.ca amazon.com.mx amazon.com.br amazon.co.jp amazon.in amazon.com.au amazon.com.tr amazon.ae amazon.sa amazon.sg media-amazon.com ssl-images-amazon.com"),
        S("Shopping", "ebay", "eBay", "ebay.com ebay.co.uk ebay.de ebay.fr ebay.it ebay.es ebay.ca ebay.com.au ebaystatic.com ebayimg.com"),
        S("Shopping", "aliexpress", "AliExpress", "aliexpress.com aliexpress.us aliexpress-media.com"),
        S("Shopping", "temu", "Temu", "temu.com kwcdn.com"),
        S("Shopping", "shein", "Shein", "shein.com shein.co.uk sheingsp.com ltwebstatic.com"),

        S("Dating", "tinder", "Tinder", "tinder.com gotinder.com tindersparks.com"),
        S("Dating", "bumble", "Bumble", "bumble.com bumbcdn.com"),
        S("Dating", "badoo", "Badoo", "badoo.com badoocdn.com"),
        S("Dating", "grindr", "Grindr", "grindr.com grindr.mobi"),

        S("Gambling and betting", "bet365", "bet365", "bet365.com"),
        S("Gambling and betting", "betano", "Betano", "betano.com betano.ro betano.de betano.pt betano.bg"),
        S("Gambling and betting", "betfair", "Betfair", "betfair.com betfair.ro"),
        S("Gambling and betting", "superbet", "Superbet", "superbet.com superbet.ro superbet.pl"),
        S("Gambling and betting", "pokerstars", "PokerStars", "pokerstars.com pokerstars.eu pokerstars.ro pokerstars.uk"),
        S("Gambling and betting", "888", "888", "888.com 888casino.com 888poker.com 888sport.com"),
        S("Gambling and betting", "williamhill", "William Hill", "williamhill.com"),
    ];

    sealed record Catalog(Service[] All, Dictionary<string, Service> ById, Dictionary<string, Service> ByDomain);
    static volatile Catalog catalog = Make([]);

    static Catalog Make(IEnumerable<Service> own)
    {
        Service[] all = [.. BuiltIn, .. own];
        var byDomain = new Dictionary<string, Service>();
        foreach (var s in all) foreach (var d in s.Domains) byDomain.TryAdd(d, s);   // a domain two services name is the first one's
        return new(all, all.ToDictionary(s => s.Id), byDomain);
    }

    public const string OwnGroup = "Your own";
    /// <summary>The services Net Labs Home knows, then the home's own.</summary>
    public static Service[] All => catalog.All;
    public static bool Known(string id) => catalog.ById.ContainsKey(id);
    /// <summary>The home's own services replaced (DnsFilter, when the settings change).</summary>
    public static void SetOwn(IEnumerable<CustomService> own) => catalog = Make(own.Select(c => new Service(c.Id, c.Name, OwnGroup, [.. c.Domains])));

    /// <summary>The domains a home gives for a service of its own, as typed: lower case, each a name; null when one isn't.</summary>
    public static List<string>? Domains(string text)
    {
        var found = text.Split([' ', ',', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries).Select(d => d.Trim().TrimEnd('.').ToLowerInvariant()).Distinct().ToList();
        return found.Count is > 0 and <= 200 && found.All(d => d.Length <= 253 && d.Contains('.') && d.Split('.').All(l => l.Length is > 0 and <= 63 && l.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))) ? found : null;
    }

    /// <summary>The service a name belongs to (the name itself or a domain above it), or null.</summary>
    public static Service? Of(string name)
    {
        var byDomain = catalog.ByDomain;
        for (string s = name; ; )
        {
            if (byDomain.TryGetValue(s, out var service)) return service;
            int dot = s.IndexOf('.');
            if (dot < 0) return null;
            s = s[(dot + 1)..];
        }
    }
}

/// <summary>
/// Safe search by DNS, the way the search engines themselves offer it to schools and homes: their names answered as
/// aliases of the hosts that only serve filtered results.
/// </summary>
public static partial class SafeSearch
{
    static readonly Dictionary<string, string> Targets = new()
    {
        ["www.bing.com"] = "strict.bing.com",
        ["duckduckgo.com"] = "safe.duckduckgo.com", ["www.duckduckgo.com"] = "safe.duckduckgo.com", ["start.duckduckgo.com"] = "safe.duckduckgo.com",
        ["www.youtube.com"] = "restrict.youtube.com", ["m.youtube.com"] = "restrict.youtube.com", ["youtubei.googleapis.com"] = "restrict.youtube.com",
        ["youtube.googleapis.com"] = "restrict.youtube.com", ["www.youtube-nocookie.com"] = "restrict.youtube.com",
        ["pixabay.com"] = "safesearch.pixabay.com",
    };

    // www.google.com and Google's country sites: www.google.ro, www.google.co.uk, www.google.com.br
    [GeneratedRegex(@"^www\.google\.(?:com|[a-z]{2}|com?\.[a-z]{2})$")]
    private static partial Regex Google();

    /// <summary>The safe host this name is answered as an alias of, or null when it isn't a search engine's.</summary>
    public static string? Target(string name) =>
        Targets.TryGetValue(name, out var t) ? t : Google().IsMatch(name) ? "forcesafesearch.google.com" : null;
}
