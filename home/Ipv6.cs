using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace NetLabsHome;

/// <summary>
/// IPv6 at home: the kernel's table of IPv6 neighbours (a device's MAC address behind each of its IPv6 addresses, so
/// its profile and name follow it there too), and router advertisements that name this server as the devices' DNS
/// server (RDNSS, RFC 8106): what Android, iOS, macOS, Windows and Linux read, where DHCPv6 isn't read by Android.
/// The advertisements say they come from no router (router lifetime 0): the home's router stays the devices' way out.
/// </summary>
public static class Ipv6
{
    // ---------------- the neighbours, from the kernel (netlink: also in a container without the ip tool) ----------------

    [DllImport("libc", SetLastError = true)] static extern int socket(int domain, int type, int protocol);
    [DllImport("libc", SetLastError = true)] static extern nint send(int fd, byte[] buffer, nint length, int flags);
    [DllImport("libc", SetLastError = true)] static extern nint recv(int fd, byte[] buffer, nint length, int flags);
    [DllImport("libc")] static extern int close(int fd);

    /// <summary>IPv6 address → MAC address, of the neighbours the kernel knows now; empty off Linux.</summary>
    public static Dictionary<string, string> Neighbours()
    {
        var found = new Dictionary<string, string>();
        if (!OperatingSystem.IsLinux()) return found;
        const int AF_NETLINK = 16, SOCK_RAW = 3, SOCK_CLOEXEC = 0x80000, AF_INET6 = 10, RTM_GETNEIGH = 30, RTM_NEWNEIGH = 28, NLMSG_DONE = 3, NLMSG_ERROR = 2;
        int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
        if (fd < 0) return found;
        try
        {
            var request = new byte[28];
            BinaryPrimitives.WriteUInt32LittleEndian(request, 28);
            BinaryPrimitives.WriteUInt16LittleEndian(request.AsSpan(4), RTM_GETNEIGH);
            BinaryPrimitives.WriteUInt16LittleEndian(request.AsSpan(6), 0x301);   // NLM_F_REQUEST | NLM_F_DUMP
            BinaryPrimitives.WriteUInt32LittleEndian(request.AsSpan(8), 1);
            request[16] = AF_INET6;
            if (send(fd, request, request.Length, 0) != request.Length) return found;
            var buffer = new byte[65536];
            for (int rounds = 0; rounds < 1000; rounds++)
            {
                int n = (int)recv(fd, buffer, buffer.Length, 0);
                if (n <= 0) return found;
                for (int at = 0; at + 16 <= n;)
                {
                    int length = (int)BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(at));
                    int type = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(at + 4));
                    if (length < 16 || at + length > n || type is NLMSG_DONE or NLMSG_ERROR) return found;
                    if (type == RTM_NEWNEIGH && length >= 28) Neighbour(buffer.AsSpan(at + 16, length - 16), found);
                    at += (length + 3) & ~3;
                }
            }
            return found;
        }
        finally { close(fd); }
    }

    // one ndmsg (family, ifindex, state, flags, type) and its attributes: NDA_DST (1) and NDA_LLADDR (2)
    static void Neighbour(ReadOnlySpan<byte> m, Dictionary<string, string> found)
    {
        int state = BinaryPrimitives.ReadUInt16LittleEndian(m[8..]);
        if ((state & 0x21) != 0) return;   // incomplete or failed: no one there
        byte[]? address = null, mac = null;
        for (int at = 12; at + 4 <= m.Length;)
        {
            int len = BinaryPrimitives.ReadUInt16LittleEndian(m[at..]), type = BinaryPrimitives.ReadUInt16LittleEndian(m[(at + 2)..]);
            if (len < 4 || at + len > m.Length) break;
            var data = m.Slice(at + 4, len - 4);
            if (type == 1 && data.Length == 16) address = data.ToArray();
            if (type == 2 && data.Length == 6) mac = data.ToArray();
            at += (len + 3) & ~3;
        }
        if (address is null || mac is null || mac.All(b => b == 0)) return;
        found[new IPAddress(address).ToString()] = string.Join(':', mac.Select(b => b.ToString("x2")));
    }

    // ---------------- router advertisements naming this server as DNS ----------------

    /// <summary>The interfaces of the home network: up, wired or wireless, not a container's or a VPN's.</summary>
    static IEnumerable<(NetworkInterface Nic, IPAddress Own)> HomeInterfaces() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211
                && !new[] { "docker", "veth", "br-", "virbr", "tailscale", "wg", "tun", "zt" }.Any(p => n.Name.StartsWith(p, StringComparison.Ordinal)))
            .Select(n => (n, Own: n.GetIPProperties().UnicastAddresses.Select(u => u.Address)
                .Where(a => a.AddressFamily == AddressFamily.InterNetworkV6 && !a.IsIPv6LinkLocal && !a.IsIPv6Multicast && !IPAddress.IsLoopback(a))
                // a unique local address (fd00::/8) is kept when the provider's prefix changes; else the global one
                .OrderBy(a => (a.GetAddressBytes()[0] & 0xFE) == 0xFC ? 0 : 1).FirstOrDefault()))
            .Where(x => x.Own is not null)
            .Select(x => (x.n, x.Own!));

    /// <summary>A router advertisement from no router, with one option: these DNS servers, for this long.</summary>
    public static byte[] Advertisement(IPAddress dns, uint seconds)
    {
        var m = new byte[16 + 24];
        m[0] = 134;                                         // router advertisement; code 0; checksum by the kernel
        // hop limit 0, flags 0, router lifetime 0 (not a router), reachable 0, retransmit 0
        m[16] = 25; m[17] = 3;                              // RDNSS, 3 × 8 bytes
        BinaryPrimitives.WriteUInt32BigEndian(m.AsSpan(20), seconds);
        dns.GetAddressBytes().CopyTo(m, 24);
        return m;
    }

    /// <summary>
    /// Sends the advertisement on every home interface (lifetime 0 takes it back). What went wrong, or null; the
    /// addresses named, for the page.
    /// </summary>
    public static (string? Error, List<string> Named) Advertise(bool on)
    {
        var named = new List<string>();
        if (!OperatingSystem.IsLinux()) return ("Router advertisements are sent on Linux only.", named);
        try
        {
            using var s = new Socket(AddressFamily.InterNetworkV6, SocketType.Raw, ProtocolType.IcmpV6);
            s.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, 255);   // RFC 4861: hop limit 255, or the devices drop it
            foreach (var (nic, own) in HomeInterfaces())
            {
                int index = nic.GetIPProperties().GetIPv6Properties().Index;
                s.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface, index);
                s.SendTo(Advertisement(own, on ? 600u : 0u), new IPEndPoint(IPAddress.Parse("ff02::1") is var all ? new IPAddress(all.GetAddressBytes(), index) : all, 0));
                named.Add($"{own} on {nic.Name}");
            }
            return (named.Count == 0 && on ? "This server has no IPv6 address of its own on the home network (only link-local ones): nothing to name." : null, named);
        }
        catch (SocketException x)
        {
            return (x.SocketErrorCode is SocketError.AccessDenied
                ? "Sending router advertisements needs the right to raw sockets (CAP_NET_RAW): the service of version 1.6 has it; in Docker, run with network_mode: host and cap_add: [NET_RAW]."
                : "Router advertisements couldn't be sent: " + x.Message, named);
        }
    }
}
