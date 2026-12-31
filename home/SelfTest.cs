using System.Net;
using System.Net.Sockets;

namespace NetLabsHome;

/// <summary>netlabs-home --selftest: the logic that needs no network, checked in a second. Exit code 0 when all holds.</summary>
static class SelfTest
{
    public static int Run()
    {
        int failed = 0;
        void Check(bool ok, string what) { if (!ok) { failed++; Console.WriteLine("FAIL  " + what); } }

        // The web server's settings file isn't watched for changes: a service starts in /, and the watch would cover the whole disk
        var files = ((IConfigurationBuilder)WebApplication.CreateSlimBuilder().Configuration).Sources.OfType<Microsoft.Extensions.Configuration.Json.JsonConfigurationSource>().ToList();
        Check(files.Count > 0 && files.All(f => !f.ReloadOnChange), "starting doesn't watch every folder under the one it starts in");

        // Hours: over midnight counts for the day it starts on. 30 Nov 2026 is a Monday.
        var night = new Hours { From = "22:00", To = "07:00", Days = [1] };
        Check(night.Covers(new DateTime(2026, 11, 30, 23, 0, 0)), "Monday 23:00 is in Monday's night");
        Check(night.Covers(new DateTime(2026, 12, 1, 6, 59, 0)), "Tuesday 06:59 is in Monday's night");
        Check(!night.Covers(new DateTime(2026, 12, 1, 7, 0, 0)), "Tuesday 07:00 is after it");
        Check(!night.Covers(new DateTime(2026, 12, 1, 23, 0, 0)), "Tuesday 23:00 isn't Monday's night");
        Check(!night.Covers(new DateTime(2026, 11, 30, 6, 0, 0)), "Monday 06:00 would be Sunday's night");
        var day = new Hours { From = "16:00", To = "19:00", Days = [1, 2] };
        Check(day.Covers(new DateTime(2026, 11, 30, 16, 0, 0)) && !day.Covers(new DateTime(2026, 11, 30, 19, 0, 0)) && !day.Covers(new DateTime(2026, 12, 2, 17, 0, 0)), "afternoon hours on their days");
        Check(!new Hours { From = "7pm", To = "x" }.Reads && !new Hours { Days = [7] }.Reads && night.Reads, "hours that don't read are refused");

        // Styles and scripts for pages: what is kept, who gets it, and the signature the browsers check
        const string userscript = "// ==UserScript==\n// @name  calm video\n// @match https://www.youtube.com/*\n// @include *://m.youtube.com/*\n// ==/UserScript==\nconsole.log(1)";
        Check(PageScripts.Header(userscript, "match").SequenceEqual(["https://www.youtube.com/*"]) && PageScripts.Header(userscript, "name").First() == "calm video"
              && !PageScripts.Header("// @match x", "match").Any(), "a userscript's header lines are read, only inside its header");
        var named = new PageScript { Code = userscript };
        Check(PageScripts.Problem(named, []) is null && named.Name == "calm video", "a script takes its name and its sites from its own header");
        Check(PageScripts.Problem(new PageScript { Name = "x", Code = "alert(1)" }, []) is not null, "a script that names no site, with none given, is refused");
        Check(PageScripts.Problem(new PageScript { Name = "x", Kind = PageScript.Style, Code = "a{}" }, []) is not null
              && PageScripts.Problem(new PageScript { Name = "x", Kind = PageScript.Style, Code = "a{}", Sites = "*" }, []) is null, "a style says which sites it is for, * for all");
        Check(PageScripts.Problem(new PageScript { Name = "x", Kind = PageScript.Style, Code = userscript, Sites = "*" }, [])?.Contains("choose Script") == true,
              "a userscript saved as a style is refused: it would sit in the page as CSS and never run");
        var tidy = new PageScript { Name = " a\tname ", Kind = PageScript.Style, Code = "a{}", Sites = " example.com \n\nhttps://*.example.org/*\nexample.com", Profiles = ["kids", "kids", "home"] };
        Check(PageScripts.Problem(tidy, ["kids"]) is null && tidy.Sites == "example.com\nhttps://*.example.org/*" && tidy.Profiles.Count == 2 && tidy.Name == "a name", "sites one a line, profiles once each, the name without control characters");
        Check(PageScripts.Problem(new PageScript { Name = "x", Kind = PageScript.Style, Code = "a{}", Sites = "not a site!" }, []) is not null
              && PageScripts.Problem(new PageScript { Name = "x", Kind = PageScript.Style, Code = "a{}", Sites = "*", Profiles = ["gone"] }, ["kids"]) is not null
              && PageScripts.Problem(new PageScript { Name = "x", Kind = "exe", Code = "a", Sites = "*" }, []) is not null
              && PageScripts.Problem(new PageScript { Name = "x", Kind = PageScript.Style, Code = new string('a', PageScripts.MaxCode + 1), Sites = "*" }, []) is not null,
              "a site that doesn't read, a profile that isn't there, another kind and code over 512 KB are refused");
        var withScripts = new Config
        {
            CustomRules = "||ads.example^\nexample.com##.banner\nexample.com#%#//scriptlet('set-constant', 'ads', 'false')",
            Profiles = [new Profile { Id = "kids", Name = "Kids" }],
            Scripts =
            [
                new() { Id = "a", Name = "All", Kind = PageScript.Style, Code = "a{}", Sites = "*" },
                new() { Id = "k", Name = "kids only", Kind = PageScript.Style, Code = "b{}", Sites = "*", Profiles = ["kids"] },
                new() { Id = "h", Name = "home only", Kind = PageScript.Style, Code = "c{}", Sites = "*", Profiles = [PageScript.Home] },
                new() { Id = "o", Name = "Off", Kind = PageScript.Style, Code = "d{}", Sites = "*", Enabled = false },
            ],
        };
        string forKids = PageScripts.For(withScripts, "kids", "Tablet", new DateTime(2026, 12, 4)), forHome = PageScripts.For(withScripts, null, "PC", new DateTime(2026, 12, 4));
        Check(forKids.Contains("\"All\"") && forKids.Contains("kids only") && !forKids.Contains("home only") && !forKids.Contains("\"Off\"") && forKids.Contains("\"profile\":\"Kids\""), "a device in a profile gets what is for everyone and for its profile");
        Check(forHome.Contains("\"All\"") && forHome.Contains("home only") && !forHome.Contains("kids only") && forHome.Contains("\"profile\":null"), "a device in none gets what is for everyone and for the home");
        Check(forHome.Contains(".banner") && forHome.Contains("scriptlet") && !forHome.Contains("ads.example^"), "the rules for the browsers go along, the DNS ones don't");
        string keys = Path.Combine(Path.GetTempPath(), "nlh-selftest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(keys);
        try
        {
            var signer = new ScriptSigner(keys);
            string signature = signer.Sign(forKids);
            Check(ScriptSigner.Verify(signer.PublicKey, forKids, signature) && !ScriptSigner.Verify(signer.PublicKey, forKids + " ", signature), "the signature holds for the text signed and no other");
            Check(new ScriptSigner(keys).PublicKey == signer.PublicKey && signer.Fingerprint.Length == 19, "the key is kept: the same after a restart");
            var other = Path.Combine(keys, "other");
            Directory.CreateDirectory(other);
            Check(!ScriptSigner.Verify(new ScriptSigner(other).PublicKey, forKids, signature), "another server's key doesn't pass for this one's");
        }
        finally { Directory.Delete(keys, recursive: true); }

        // Services and safe search
        Check(Services.Of("m.youtube.com")?.Id == "youtube" && Services.Of("youtube.com")?.Id == "youtube", "YouTube's names are YouTube");
        Check(Services.Of("example.com") is null && Services.Of("notyoutube.com") is null, "other names are no service");
        var p = new Policy { Services = ["youtube"], ServiceHours = [day] };
        Check(p.Blocker("www.youtube.com", new DateTime(2026, 11, 30, 17, 0, 0)) is not null && p.Blocker("www.youtube.com", new DateTime(2026, 11, 30, 20, 0, 0)) is null, "a service blocked only in its hours");
        Check(new Policy { Offline = [night] }.Blocker("example.com", new DateTime(2026, 11, 30, 23, 0, 0)) == Policy.OfflineList, "hours without internet block every name");
        Check(new Policy { Services = ["nope"] }.Problem() is not null && p.Problem() is null, "an unknown service is refused");
        Check(SafeSearch.Target("www.google.co.uk") == "forcesafesearch.google.com" && SafeSearch.Target("www.google.ro") is not null, "Google's country sites are made safe");
        Check(SafeSearch.Target("www.google.evil.com") is null && SafeSearch.Target("mail.google.com") is null && SafeSearch.Target("www.bing.com") == "strict.bing.com", "only the search engines' own names");

        // $important, in AdGuard Home's order: important allow, important block, allow, block
        var rules = new NetLabs.Rules();
        rules.Add("||ads.example^\n@@||ok.example^\n||ok.example^\n||forced.example^$important\n@@||forced.example^\n@@||free.example^$important\n||free.example^$important\n||x.example^$important,client=a\n/^track[0-9]\\./$important\n@@||track1.example^", "t");
        Check(rules.Blocker("a.ads.example") == "t" && rules.Blocker("ok.example") is null, "a plain allow wins over a plain block");
        Check(rules.Blocker("forced.example") == "t", "an important block wins over a plain allow");
        Check(rules.Blocker("free.example") is null, "an important allow wins over an important block");
        Check(rules.Blocker("x.example") is null && rules.Skipped == 1, "$important with another modifier is skipped, like the rest");
        Check(rules.Blocker("track1.example") == "t" && rules.Allows("ok.example") && !rules.Allows("ads.example"), "an important pattern wins too; allow rules are known as such");
        Check(new Policy { Categories = ["adult"] }.Problem() is null && new Policy { Categories = ["nope"] }.Problem() is not null, "a category is one of those known");

        // names made to look like others, and the addresses a public name shouldn't answer with
        Check(Protection.LookAlike("xn--80ak6aa92e.com") && Protection.LookAlike("www.xn--pypal-4ve.com"), "Cyrillic letters passing for Latin ones are caught");
        Check(!Protection.LookAlike("xn--e1afmkfd.xn--p1ai") && !Protection.LookAlike("xn--mnchen-3ya.de") && !Protection.LookAlike("example.com"), "a name honestly in its own script is left alone");
        Check(Protection.IsPrivate(IPAddress.Parse("192.168.1.5")) && Protection.IsPrivate(IPAddress.Parse("fd00::1")) && !Protection.IsPrivate(IPAddress.Parse("93.184.216.34")) && !Protection.IsPrivate(IPAddress.Parse("0.0.0.0")), "home addresses are told from the internet's");
        // an answer with a CNAME to a tracker and an address: www.site.test CNAME tracker.example, A 192.168.1.9
        byte[] reply = [0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 3, (byte)'w', (byte)'w', (byte)'w', 4, (byte)'s', (byte)'i', (byte)'t', (byte)'e', 4, (byte)'t', (byte)'e', (byte)'s', (byte)'t', 0, 0, 1, 0, 1,
            0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 17, 7, (byte)'t', (byte)'r', (byte)'a', (byte)'c', (byte)'k', (byte)'e', (byte)'r', 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 0,
            0xC0, 43, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 1, 9];
        Check(NetLabs.DnsPacket.AliasTargets(reply) is ["tracker.example"] && NetLabs.DnsPacket.Addresses(reply) is [var given] && given.Equals(IPAddress.Parse("192.168.1.9")), "an answer's alias and address are read");

        // an answer past its time: gone without the option, given and said to be stale with it
        var cache = new NetLabs.DnsCache();
        byte[] question = NetLabs.DnsPacket.Query("www.site.test", 1);
        reply[40] = 1; reply[69] = 1;   // both records' time to live: one second
        cache.Put(question, "www.site.test", question.Length, reply);
        Check(cache.Get(question, "www.site.test", question.Length, 4096, out bool early) is not null && !early, "a kept answer is given while it holds");
        Thread.Sleep(1100);
        cache.ServeStale = true;
        Check(cache.Get(question, "www.site.test", question.Length, 4096, out bool late) is not null && late, "past its time it is still given, and said to be stale");
        cache.ServeStale = false;
        Check(cache.Get(question, "www.site.test", question.Length, 4096, out _) is null, "without the option it is gone");

        // "no such name" with a zone that says to keep it for half an hour: a name made meanwhile must not wait that long
        byte[] none = [.. question, 0xC0, 16, 0, 6, 0, 1, 0, 0, 7, 8, 0, 22, 0, 0, .. new byte[16], 0, 0, 7, 8];
        none[2] = 0x81; none[3] = 0x83; none[9] = 1;   // one record in the authority section: the zone's SOA, 1800 seconds twice
        cache.Put(question, "www.site.test", question.Length, none);
        Check(cache.Get(question, "www.site.test", question.Length, 4096, out _) is { } kept && (kept[3] & 0x0F) == 3 && kept[question.Length + 8] == 0 && kept[question.Length + 9] is > 50 and <= 60
            && none[question.Length + 8] == 0 && none[question.Length + 9] == 60, "\"no such name\" is kept a minute at most, here and by whoever asked");

        // DHCP: two addresses to give, one fixed
        var net = new Dhcp.Net(IPAddress.Parse("192.168.1.2"), IPAddress.Parse("255.255.255.0"), IPAddress.Parse("192.168.1.1"),
            Dhcp.Number(IPAddress.Parse("192.168.1.100")), Dhcp.Number(IPAddress.Parse("192.168.1.101")),
            new() { ["02:00:00:00:00:0f"] = Dhcp.Number(IPAddress.Parse("192.168.1.50")) }, TimeSpan.FromHours(1));
        var dhcp = new Dhcp(null!);
        var now = new DateTime(2026, 11, 30, 12, 0, 0);
        (byte Kind, string Yours, IPEndPoint To)? Ask(byte mac, byte kind, string? want = null, bool toServer = true)
        {
            var m = new byte[300];
            m[0] = 1; m[1] = 1; m[2] = 6; m[7] = mac; m[28] = 2; m[33] = mac;
            new byte[] { 99, 130, 83, 99 }.CopyTo(m, 236);
            int at = 240;
            m[at++] = 53; m[at++] = 1; m[at++] = kind;
            if (want is not null) { m[at++] = 50; m[at++] = 4; IPAddress.Parse(want).GetAddressBytes().CopyTo(m, at); at += 4; }
            if (kind == 3 && toServer) { m[at++] = 54; m[at++] = 4; net.Server.GetAddressBytes().CopyTo(m, at); at += 4; }
            m[at] = 255;
            if (dhcp.Answer(m, net, now) is not { } a) return null;
            var o = Dhcp.Options(a.Reply)!;
            return (o[53][0], new IPAddress(a.Reply.AsSpan(16, 4)).ToString(), a.To);
        }
        Check(Ask(0x0a, 1) is { Kind: 2, Yours: "192.168.1.100" } offer && offer.To.Address.Equals(IPAddress.Broadcast) && offer.To.Port == 68, "the first device is offered the first address, by broadcast");
        Check(Ask(0x0a, 3, "192.168.1.100") is { Kind: 5, Yours: "192.168.1.100" }, "and gets it when it asks");
        Check(Ask(0x0b, 1) is { Kind: 2, Yours: "192.168.1.101" }, "the second device is offered the next one");
        Check(Ask(0x0b, 3, "192.168.1.100") is { Kind: 6 }, "asking for the first device's address is refused");
        Check(Ask(0x0b, 3, "192.168.1.101") is { Kind: 5 }, "its own is given");
        Check(Ask(0x0c, 1) is null, "a third device finds the range full");
        Check(Ask(0x0f, 1) is { Kind: 2, Yours: "192.168.1.50" }, "a device with a fixed address gets that one");
        Check(Ask(0x0a, 1) is { Yours: "192.168.1.100" }, "a device that asks again keeps its address");
        Check(Ask(0x0a, 7) is null && Ask(0x0c, 1) is { Yours: "192.168.1.100" }, "a released address goes to the next device");
        Check(dhcp.Answer(new byte[100], net, now) is null && dhcp.Answer(new byte[300], net, now) is null, "what isn't DHCP gets no answer");
        var lease = Dhcp.Options(dhcp.Answer(Request(), net, now)!.Value.Reply)!;
        Check(lease[6].SequenceEqual(net.Server.GetAddressBytes()) && lease[3].SequenceEqual(net.Router.GetAddressBytes()) && lease[1].SequenceEqual(net.Mask.GetAddressBytes()), "a lease names this filter as DNS, the router and the mask");
        var both = Dhcp.Options(dhcp.Answer(Request(), net with { SecondDns = IPAddress.Parse("192.168.1.3") }, now)!.Value.Reply)!;
        Check(both[6].SequenceEqual(new byte[] { 192, 168, 1, 2, 192, 168, 1, 3 }), "with a second server, a lease names both, this one first");

        // IPv6: a router advertisement from no router, naming one DNS server for ten minutes
        var ra = Ipv6.Advertisement(IPAddress.Parse("fd00::53"), 600);
        Check(ra.Length == 40 && ra[0] == 134 && ra[6] == 0 && ra[7] == 0 && ra[16] == 25 && ra[17] == 3
            && System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(ra.AsSpan(20)) == 600 && new IPAddress(ra.AsSpan(24, 16).ToArray()).ToString() == "fd00::53",
            "a router advertisement: lifetime 0 as a router, the RDNSS option with the address");

        // Rules for some devices, some kinds of query, or with an answer of their own
        var (scoped, plain) = ScopedRules.Parse(string.Join('\n', "||a.example^$client=192.168.1.20|'Kids, tablet'", "||b.example^$dnstype=AAAA", "||c.example^$denyallow=ok.c.example",
            "||d.example^$dnsrewrite=10.1.2.3", "||e.example^$dnsrewrite=NXDOMAIN;;", "@@||a.example^$client=192.168.1.20,important", "||f.example^$client=~192.168.1.0/24",
            "||plain.example^", "||other.example^$ctag=x", "||g.example^$dnsrewrite=NOERROR;CNAME;target.example"));
        var kid = IPAddress.Parse("192.168.1.20"); var guest = IPAddress.Parse("192.168.1.30"); var far = IPAddress.Parse("10.0.0.5");
        Check(scoped.Count == 8 && plain.Contains("||plain.example^") && plain.Contains("$ctag"), "the scoped rules are taken out, the plain and the unknown ones are left");
        Check(scoped.Decide("x.a.example", "A", kid, () => null) is { Allow: true }, "an important allow for a device wins over its block");
        Check(scoped.Decide("a.example", "A", guest, () => "Kids, tablet") is { Allow: false, Rewrite: null } && scoped.Decide("a.example", "A", guest, () => "TV") is null, "a device is named by the name given to it, commas and all");
        Check(scoped.Decide("b.example", "AAAA", guest, () => null) is { Allow: false } && scoped.Decide("b.example", "A", guest, () => null) is null, "only that kind of query");
        Check(scoped.Decide("c.example", "A", null, () => null) is not null && scoped.Decide("ok.c.example", "A", null, () => null) is null && scoped.Decide("x.ok.c.example", "A", null, () => null) is null, "the name, but not the ones kept out");
        Check(scoped.Decide("d.example", "A", null, () => null)?.Rewrite is { Rcode: 0, Addresses: [var to] } && to.ToString() == "10.1.2.3", "answered with the address of the rule");
        Check(scoped.Decide("e.example", "A", null, () => null)?.Rewrite?.Rcode == NetLabs.DnsPacket.NxDomain && scoped.Decide("g.example", "A", null, () => null)?.Rewrite?.Target == "target.example", "the long forms: no such name, an alias");
        Check(scoped.Decide("f.example", "A", far, () => null) is not null && scoped.Decide("f.example", "A", guest, () => null) is null, "all but a range");

        // What the MCP tool takes as a rule: only what the filter reads, or the agent believes it blocked something
        Check(new[] { "||a.example^", "@@||a.example^$important", "|a.example^", "0.0.0.0 a.example", "0.0.0.0" + (char)9 + "a.example", "/^ads?[0-9]/", "||a*.example^", "||a.example^$client=192.168.1.20", "||a.example^$dnsrewrite=NXDOMAIN;;" }.All(Mcp.Reads), "the rules the filter reads are taken");
        Check(!new[] { "", "! a note", "# a note", "||a.example^$ctag=x", "a.example##.banner", "/[/", "||a.example^"  + (char)10 + "||b.example^", "not a rule" }.Any(Mcp.Reads), "those it would skip are refused");

        // The second step of signing in: RFC 6238's own numbers (the secret "12345678901234567890")
        const string Rfc = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        Check(Store.TotpCode(Rfc, DateTime.UnixEpoch.AddSeconds(59)) == "287082" && Store.TotpCode(Rfc, DateTime.UnixEpoch.AddSeconds(1111111109)) == "081804", "the codes of RFC 6238");
        Check(Store.TotpMatches(Rfc, Store.TotpCode(Rfc, DateTime.UtcNow)) && Store.TotpMatches(Rfc, Store.TotpCode(Rfc, DateTime.UtcNow, -1)) && !Store.TotpMatches(Rfc, "12345") && !Store.TotpMatches(Rfc, null)
            && !Store.TotpMatches(Rfc, Store.TotpCode(Rfc, DateTime.UtcNow, 5)), "this moment's code and the one before, nothing else");
        Check(Store.NewTotpSecret() is { Length: 32 } made && made != Store.NewTotpSecret(), "a secret of 160 bits, new each time");

        // AdGuard Home's YAML
        var yaml = MiniYaml.Read("dns:" + '\n' + "  upstream_dns:" + '\n' + "    - 9.9.9.9" + '\n' + "    - '[/lan/]192.168.1.1'" + '\n' + "  fallback_dns: []" + '\n' + "filters:" + '\n'
            + "  - enabled: true" + '\n' + "    url: https://example.com/a.txt" + '\n' + "  - enabled: false" + '\n' + "    url: https://example.com/b.txt" + '\n' + "user_rules:" + '\n' + "- '||x.example^'" + '\n');
        Check(yaml is not null && yaml["dns"] is Dictionary<string, object?> ydns && ydns["upstream_dns"] is List<object?> { Count: 2 } ups && (string?)ups[1] == "[/lan/]192.168.1.1" && ydns["fallback_dns"] is List<object?> { Count: 0 }
            && yaml["filters"] is List<object?> { Count: 2 } fl && fl[1] is Dictionary<string, object?> second && (string?)second["enabled"] == "false"
            && yaml["user_rules"] is List<object?> { Count: 1 } ur && (string?)ur[0] == "||x.example^", "AdGuard Home's settings file reads: maps, lists, quoted values, lists at their key's own column");
        Check(MiniYaml.Read("just words") is null && MiniYaml.Read("") is null, "what isn't such a file doesn't read");

        // The page for blocked names: the address a blocked query came to, and a certificate for that name alone
        foreach (var (ok, what) in PageChecks().GetAwaiter().GetResult()) Check(ok, what);
        using (var cert = BlockPage.Make(BlockPage.CertificateName("Ads.Example.")))
            Check(cert.MatchesHostname("ads.example") && !cert.MatchesHostname("other.example") && cert.Subject == cert.Issuer && cert.HasPrivateKey
                && cert.Extensions.OfType<System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension>().Single() is { CertificateAuthority: false, Critical: true }
                && cert.NotAfter <= DateTime.Now.AddDays(7), "a certificate made for a blocked name: that name alone, self-signed, 7 days, not a CA");
        Check(BlockPage.CertificateName("not a name") == "blocked.invalid" && BlockPage.CertificateName(null) == "blocked.invalid" && BlockPage.CertificateName("a..b") == "blocked.invalid",
            "what isn't a host name gets a certificate for no site");

        // The recursive resolver, in a small internet of its own on this machine's loopback addresses
        foreach (var (ok, what) in RecursiveChecks().GetAwaiter().GetResult()) Check(ok, what);

        Console.WriteLine(failed == 0 ? "selftest: all holds" : $"selftest: {failed} failed");
        return failed == 0 ? 0 : 1;

        // a DNS server on a free port of 127.0.0.1 (and ::1), blocking blocked.example, with the page's mode on
        static async Task<List<(bool, string)>> PageChecks()
        {
            var results = new List<(bool, string)>();
            using var server = new NetLabs.DnsServer(IPAddress.Parse("127.0.0.9")) { BlockMode = BlockPage.Mode, PageAddress = BlockPage.Reachable };
            server.Rules.Add("||blocked.example^", "t");
            bool six = Socket.OSSupportsIPv6;
            int port;
            using (var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0))) port = ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
            try { server.Start(six ? [IPAddress.Loopback, IPAddress.IPv6Loopback] : [IPAddress.Loopback], port); }
            catch (SocketException x) { Console.WriteLine("skip  the page's answers: " + x.Message); return results; }
            async Task<string> Ask(IPAddress to, ushort type)
            {
                using var udp = new UdpClient(to.AddressFamily);
                byte[] q = NetLabs.DnsPacket.Query("blocked.example", type);
                await udp.SendAsync(q, new IPEndPoint(to, port));
                var r = (await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3))).Buffer;
                return (r[3] & 0x0F) != 0 ? "rcode " + (r[3] & 0x0F) : string.Join(",", NetLabs.DnsPacket.Addresses(r)) is { Length: > 0 } a ? a : "none";
            }
            results.Add((await Ask(IPAddress.Loopback, 1) == "127.0.0.1" && await Ask(IPAddress.Loopback, 28) == "none" && await Ask(IPAddress.Loopback, 16) == "none",
                "page: a blocked A query gets the address it came to; AAAA asked at an IPv4 address and other types get nothing"));
            if (six) results.Add((await Ask(IPAddress.IPv6Loopback, 28) == "::1" && await Ask(IPAddress.IPv6Loopback, 1) == "none", "page: asked at an IPv6 address, AAAA gets it and A nothing"));
            results.Add((await server.Resolve(NetLabs.DnsPacket.Query("blocked.example", 1), null) is { } other && string.Join(",", NetLabs.DnsPacket.Addresses(other)) == "0.0.0.0",
                "page: a query that came another way (encrypted DNS) gets 0.0.0.0"));
            server.PageAddress = null;
            results.Add((await Ask(IPAddress.Loopback, 1) == "0.0.0.0", "page: with the mode off, 0.0.0.0 again"));
            return results;
        }

        static async Task<List<(bool, string)>> RecursiveChecks()
        {
            static Recursive.Record A(string name, string address) => new(name, 1, 1, 300, IPAddress.Parse(address).GetAddressBytes());
            static Recursive.Record Name(string name, ushort type, string target) => new(name, type, 1, 300, Recursive.Wire(target));
            static Recursive.Record Soa(string zone) => new(zone, 6, 1, 300, [.. Recursive.Wire("ns." + zone), .. Recursive.Wire("admin." + zone), .. new byte[20]]);
            static bool Under(string name, string zone) => name == zone || name.EndsWith("." + zone, StringComparison.Ordinal);
            // each server: what it says of a name (rcode, answers, authority, additional)
            var servers = new Dictionary<string, Func<string, ushort, (int, List<Recursive.Record>, List<Recursive.Record>, List<Recursive.Record>)>>
            {
                ["127.0.0.1"] = (n, t) =>   // the root
                    Under(n, "test") ? (0, [], [Name("test", 2, "ns.test")], [A("ns.test", "127.0.0.2")])
                    : Under(n, "other") ? (0, [], [Name("other", 2, "ns.other")], [A("ns.other", "127.0.0.3")])
                    : (3, [], [Soa("")], []),
                ["127.0.0.2"] = (n, t) =>   // test.
                    n == "a.test" ? (0, [A("a.test", "10.0.0.1")], [], [])
                    : n == "alias.test" ? (0, [Name("alias.test", 5, "b.other")], [], [])
                    : n == "mx.test" && t == 1 ? (0, [], [Soa("test")], [])
                    : Under(n, "sub.test") ? (0, [], [Name("sub.test", 2, "ns.other")], [A("ns.other", "127.0.0.66")])   // glue for another zone: a lie
                    : (3, [], [Soa("test")], []),
                ["127.0.0.3"] = (n, t) =>   // other.
                    n == "b.other" ? (0, [A("b.other", "10.0.0.2")], [], [])
                    : n == "ns.other" ? (0, [A("ns.other", "127.0.0.4")], [], [])
                    : (3, [], [Soa("other")], []),
                ["127.0.0.4"] = (n, t) =>   // sub.test., served by ns.other
                    n == "x.sub.test" ? (0, [A("x.sub.test", "10.0.0.3")], [], []) : (3, [], [Soa("sub.test")], []),
            };
            var results = new List<(bool, string)>();
            using var stop = new CancellationTokenSource();
            var sockets = new List<UdpClient>();
            int port = 0;
            try
            {
                var first = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.1"), 0));
                port = ((IPEndPoint)first.Client.LocalEndPoint!).Port;
                sockets.Add(first);
                foreach (var ip in servers.Keys.Skip(1)) sockets.Add(new UdpClient(new IPEndPoint(IPAddress.Parse(ip), port)));
            }
            catch (SocketException x) { Console.WriteLine("skip  the recursive resolver: " + x.Message); return results; }   // a system without 127.0.0.2…
            foreach (var u in sockets)
            {
                var say = servers[((IPEndPoint)u.Client.LocalEndPoint!).Address.ToString()];
                _ = Task.Run(async () =>
                {
                    while (!stop.IsCancellationRequested)
                    {
                        UdpReceiveResult r;
                        try { r = await u.ReceiveAsync(stop.Token); } catch (Exception) { return; }
                        if (Recursive.Read(r.Buffer) is not { } q) continue;
                        var (rcode, an, ns, ad) = say(q.Question.ToLowerInvariant(), q.QuestionType);
                        byte[] reply = Recursive.Write(System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(r.Buffer), (ushort)(0x8400 | rcode), q.Question, q.QuestionType, an, ns, additional: ad);
                        await u.SendAsync(reply, r.RemoteEndPoint);
                    }
                });
            }
            var (roots, oldPort) = (Recursive.Roots, Recursive.Port);
            Recursive.Roots = [IPAddress.Parse("127.0.0.1")]; Recursive.Port = port;
            try
            {
                async Task<(int Rcode, List<Recursive.Record> Answers)> Ask(string name, ushort type = 1)
                {
                    byte[] query = Recursive.Write(0x1234, 0x0100, name, type, [], []);
                    var reply = await Recursive.Ask(query, CancellationToken.None);
                    return reply is null ? (-1, []) : Recursive.Read(reply) is { } m && reply[0] == 0x12 && reply[1] == 0x34 && (m.Flags & 0x0080) != 0 ? (m.Rcode, m.Answers) : (-2, []);
                }
                static string Ips(List<Recursive.Record> l) => string.Join(",", l.Where(r => r.Type == 1).Select(r => new IPAddress(r.Data).ToString()));
                var a = await Ask("a.test");
                results.Add((a.Rcode == 0 && Ips(a.Answers) == "10.0.0.1", "recursive: from the root to the zone's own server, in the device's id"));
                var alias = await Ask("alias.test");
                results.Add((alias.Rcode == 0 && alias.Answers.Count == 2 && alias.Answers[0].Type == 5 && Ips(alias.Answers) == "10.0.0.2", "recursive: an alias into another zone is followed"));
                var deep = await Ask("x.sub.test");
                results.Add((deep.Rcode == 0 && Ips(deep.Answers) == "10.0.0.3", "recursive: glue for another zone is not believed; that server's address is asked for"));
                results.Add(((await Ask("nope.test")).Rcode == 3, "recursive: a name that doesn't exist is NXDOMAIN"));
                var empty = await Ask("mx.test");
                results.Add((empty.Rcode == 0 && empty.Answers.Count == 0, "recursive: a name without that kind of record is an empty answer"));
                results.Add(((await Ask("a.test")).Rcode == 0 && Recursive.Problem is null, "recursive: asked again, from the zone kept"));
            }
            finally
            {
                Recursive.Roots = roots; Recursive.Port = oldPort;
                stop.Cancel();
                foreach (var u in sockets) u.Dispose();
            }
            return results;
        }

        byte[] Request()
        {
            var m = new byte[300];
            m[0] = 1; m[1] = 1; m[2] = 6; m[28] = 2; m[33] = 0x0b;
            new byte[] { 99, 130, 83, 99, 53, 1, 3, 50, 4, 192, 168, 1, 101, 255 }.CopyTo(m, 236);
            return m;
        }
    }
}
