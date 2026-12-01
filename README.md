# Net Labs Home

A DNS filter for every device on the home network: ads and trackers blocked for phones, TVs and computers alike,
services blocked by name, profiles for the kids' devices with hours and safe search, and a page to see and run it
all. Free, GPL-3.0. It runs on Linux, 64-bit x86 and ARM (a Raspberry Pi 3 or newer with a 64-bit system), in
Docker, on Windows 10 and later, and on macOS.

Page, screenshots and guides: https://protagonistlabs.app/netlabs-home/

## What it does

- **Filter lists** in AdGuard's syntax, hosts files or plain domain lists, downloaded again once a day; custom rules
  in AdGuard Home's syntax (`$important`, `$client`, `$dnstype`, `$denyallow`, `$dnsrewrite`), and "Check a name",
  which says what the filter does with a name and why. Aliases (CNAMEs) are followed, look-alike names and DNS
  rebinding blocked.
- **Blocked services**: 67 services in eight groups, each a switch, and services of your own; seven categories
  blocked as a whole (adult sites, gambling, piracy, dating, drugs, scams, ways around the filter); time a day for a
  service.
- **Profiles** (Kids, Guests, one device, or from an age) with blocked services, hours without internet, safe search,
  lists and upstream servers of their own. A device is known by its MAC address, over IPv4 and IPv6.
- **Asking for a site**: a device opens `/ask`, sees what was blocked for it and asks; the answer is given on the
  Dashboard. Word of new devices, requests and the week's numbers to ntfy, a webhook or mail.
- **Dashboard and query log**: queries, blocked, top devices, names, lists and upstream servers, for today, 7, 30 or
  90 days; every query with its device and the reason, kept from none to a year. Prometheus metrics.
- **Claude's connector**: MCP at `/api/v1/mcp` with a key, so Claude (or any MCP client) reads the numbers and the log
  and makes changes when asked: block a service for a profile, answer a request, allow a site.
- **Upstream**: DNS over HTTPS or TLS, plain DNS, or `recursive` (from the root servers down, no provider); every
  server at once, fallback servers, kept answers given while they are asked again.
- **Encrypted DNS for your devices** over DNS over TLS and DNS over HTTPS, with your certificate or one from Let's
  Encrypt (http-01, or dns-01 through Cloudflare or DuckDNS), at home and, with a token per device, away from it; a QR
  code for iPhone, iPad and Mac.
- **A second server** that takes the first one's settings every minute; a DHCP server (IPv4) that names both; IPv6
  router advertisements naming the server as DNS.
- **AdGuard Home's settings** brought over from its `AdGuardHome.yaml`; local records, names asked of another server,
  a backup of the settings in one file; two-step sign-in and HTTPS for the page.

It filters names, not traffic: a program that connects by address, or a device set to another DNS server, goes around
it. The page comes in eleven languages, translated by machine and not yet checked by people who speak them.

## Install

On Debian, Ubuntu, Mint, Fedora, Arch or CachyOS:

    curl -fsSL https://protagonistlabs.app/netlabs-home/install.sh | sudo sh

It adds the signed package repository to the system's package manager, installs the package and starts the service.
Updates then come with the system's own. The script is [home/packaging/install.sh](home/packaging/install.sh).

With Docker, on the server's own address in place of `192.168.1.10`:

    docker run -d --name netlabs-home --restart unless-stopped \
      -p 192.168.1.10:53:53/udp -p 192.168.1.10:53:53/tcp -p 192.168.1.10:3000:3000/tcp \
      -v netlabs-home-data:/data -e TZ=Etc/UTC \
      --sysctl net.ipv4.ip_unprivileged_port_start=0 \
      --cap-drop ALL --security-opt no-new-privileges:true --read-only \
      ghcr.io/limburatorul/netlabs-home:1

or with [home/packaging/compose.yaml](home/packaging/compose.yaml).

On Windows 10 and later, the installer from the [latest release](https://github.com/limburatorul/netlabs-home/releases/latest)
runs it at every start of Windows and lets the home network reach it through the firewall. On macOS, unpack the
release's `macos` archive and run `sudo sh install.sh` (it sets it up with launchd).

Then open `http://<the server>:3000/` and set its
password at once: until one is set, anyone on your network can.

## Build and check

.NET 10 SDK:

    dotnet publish home/NetLabsHome.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true

`netlabs-home --selftest` checks the logic that needs no network (the recursive resolver against a small internet of
its own on the loopback addresses); `home/packaging/check.py` checks the settings end to end against a running server;
`home/packaging/acmetest.sh` asks Pebble, Let's Encrypt's test server, for a certificate; `home/packaging/strings.js
--check` says what each translation lacks. `src/NetLabs/` holds the DNS engine files it shares with
[Net Labs](https://protagonistlabs.app/netlabs/), the network monitor and firewall for Windows and Linux.
`home/packaging/` has the scripts that make the packages, the repositories, the image and the site's screenshots.

## License

GPL-3.0, see [LICENSE](LICENSE). Copyright (c) 2026 Protagonist Labs.

The services' logos (`home/wwwroot/icons.json`) come from [Simple Icons](https://simpleicons.org), CC0 1.0. They are
their owners' trademarks, shown only to name the services; Net Labs Home is not affiliated with any of them.
