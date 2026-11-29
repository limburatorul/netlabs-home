# Net Labs Home

A DNS filter for every device on the home network: ads and trackers blocked for phones, TVs and computers alike,
services blocked by name, profiles for the kids' devices with hours and safe search, and a page to see and run it
all. Free, GPL-3.0. It runs on Linux, 64-bit x86 and ARM (a Raspberry Pi 3 or newer with a 64-bit system), and in
Docker.

Page, screenshots and guides: https://protagonistlabs.app/netlabs-home/

## What it does

- **Filter lists** in AdGuard's syntax, hosts files or plain domain lists, downloaded again once a day; custom rules (`$important` is read, as AdGuard Home reads it),
  and "Check a name", which says what the filter does with a name and why.
- **Blocked services**: 67 services in eight groups, each a switch, and services of your own; adult sites and gambling
  blocked as a whole, by a list kept for each.
- **Profiles** (Kids, Guests, one device) with blocked services, hours without internet and safe search of their own
  in place of the home's. A device is known by its MAC address when the server sees it on its own network.
- **Dashboard and query log**: queries, blocked, top devices, names, lists and upstream servers, for today, 7 or 30
  days; every query with its device and the reason, kept 30 days.
- **Encrypted DNS**, both ways: upstream over DNS over HTTPS or TLS; and for your devices over DNS over TLS and DNS
  over HTTPS with a certificate you bring, at home and, with a token per device, away from it.
- **A DHCP server** (IPv4) for the router that won't let you change its DNS server. It doesn't start beside another.
- **Local records**, names asked of another server (the router for `.lan`), a backup of the settings in one file.

It filters names, not traffic: a program that connects by address, or a device set to another DNS server, goes around
it. The interface is in English.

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

or with [home/packaging/compose.yaml](home/packaging/compose.yaml). Then open `http://<the server>:3000/` and set its
password at once: until one is set, anyone on your network can.

## Build and check

.NET 10 SDK:

    dotnet publish home/NetLabsHome.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true

`netlabs-home --selftest` checks the logic that needs no network; `home/packaging/check.py` checks the settings end
to end against a running server. `src/NetLabs/` holds the DNS engine files it shares with
[Net Labs](https://protagonistlabs.app/netlabs/), the network monitor and firewall for Windows and Linux.
`home/packaging/` has the scripts that make the packages, the repositories, the image and the site's screenshots.

## License

GPL-3.0, see [LICENSE](LICENSE). Copyright (c) 2026 Protagonist Labs.

The services' logos (`home/wwwroot/icons.json`) come from [Simple Icons](https://simpleicons.org), CC0 1.0. They are
their owners' trademarks, shown only to name the services; Net Labs Home is not affiliated with any of them.
