# Net Labs Home

A DNS filter for every device on the home network: ads and trackers blocked for phones, TVs and
computers alike, with a web interface to see and manage it. Free, GPL-3.0. It runs on Linux, 64-bit x86 and ARM
(Raspberry Pi 3 and newer with a 64-bit system).

Page, guides and screenshots: https://protagonistlabs.app/netlabs/#home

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

or with [home/packaging/compose.yaml](home/packaging/compose.yaml). Then open `http://<the server>:3000/` and type the
setup code from the log (`sudo journalctl -u netlabs-home | grep 'setup code'`, or `docker logs netlabs-home`).

## Build

.NET 10 SDK:

    dotnet publish home/NetLabsHome.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true

`src/NetLabs/` holds the DNS engine files it shares with [Net Labs](https://protagonistlabs.app/netlabs/), the
network monitor and firewall for Windows and Linux. `home/packaging/` has the scripts that make the packages, the
repositories and the image.

## License

GPL-3.0, see [LICENSE](LICENSE). Copyright (c) 2026 Protagonist Labs.
