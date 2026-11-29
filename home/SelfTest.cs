using System.Net;

namespace NetLabsHome;

/// <summary>netlabs-home --selftest: the logic that needs no network, checked in a second. Exit code 0 when all holds.</summary>
static class SelfTest
{
    public static int Run()
    {
        int failed = 0;
        void Check(bool ok, string what) { if (!ok) { failed++; Console.WriteLine("FAIL  " + what); } }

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

        Console.WriteLine(failed == 0 ? "selftest: all holds" : $"selftest: {failed} failed");
        return failed == 0 ? 0 : 1;

        byte[] Request()
        {
            var m = new byte[300];
            m[0] = 1; m[1] = 1; m[2] = 6; m[28] = 2; m[33] = 0x0b;
            new byte[] { 99, 130, 83, 99, 53, 1, 3, 50, 4, 192, 168, 1, 101, 255 }.CopyTo(m, 236);
            return m;
        }
    }
}
