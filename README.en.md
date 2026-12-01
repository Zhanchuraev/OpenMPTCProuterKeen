# OpenMPTCProuterKeen

[Русский](README.md) · [Panel user guide](docs/PANEL.en.md) · [Shared VPS deployment](server/README.en.md) · [Releases](https://github.com/Zhanchuraev/OpenMPTCProuterKeen/releases)

**Combine Keenetic and Netcraze internet uplinks through your own VPS.** The panel shows which paths are working, how many bytes each one has carried and the round-trip time to the server. You can use wired broadband, a cellular modem and a Wireless ISP connection to another Wi-Fi network.

OpenMPTCProuterKeen runs in Entware on ARM64. The Go management panel controls a statically compiled MQVPN 0.20.0 transport. Multipath QUIC runs in user space and creates a dedicated TUN interface. This works independently of kernel MPTCP support. OpenMPTCProuterKeen is an independent project for stock router firmware, inspired by [OpenMPTCProuter](https://github.com/Ysurac/openmptcprouter).

![System monitor in the light theme, showing three uplinks with demo data](docs/images/monitor-en.png)

## Features

Hardware testing on a Netcraze Ultra NC-1812 with Linux 4.9 and ARM64 Entware covered wired broadband, a cellular modem and 5 GHz Wireless ISP. A 6 MiB file matched its SHA-256 on each uplink individually and with all three combined. Short HTTPS requests continued to use the same VPS when any two paths were blocked. Throughput depends on latency, loss and load. [Three-link CI test](https://github.com/Zhanchuraev/OpenMPTCProuterKeen/actions/workflows/engine.yml)

- One VPS profile, one to eight network interfaces, and editable ISP names.
- Load balancing, UDP flow pinning, and lowest-latency path selection. Hybrid TCP and failover between available paths are supported.
- A system monitor showing tunnel state, per-path RTT, path traffic and overall TUN counters.
- Russian and English, light and dark themes, mobile layout, an independent panel account, and administrator reset over SSH.
- TLS verification and shared-key authentication. Leaving the key field empty when editing a profile keeps the stored key.
- SOCKS5 for an individual TCP application. To send a device’s internet traffic through the tunnel, enable the optional Keenetic connection policy and assign it to the client in the router’s web interface.

## Requirements

| Location | Requirements |
|---|---|
| Router | A Linux AArch64 Keenetic or Netcraze (`uname -m` reports `aarch64`), Entware installed at `/opt`, root access, `/dev/net/tun` and the `ip` command. The installer uses `curl`, `tar`, `sha256sum`, `mktemp` and outbound HTTPS to GitHub. |
| Uplinks | Each selected interface needs an outgoing UDP path to the VPS IPv4 address and port. One uplink is enough for the first connection. Two or more enable aggregation and failover tests. |
| Server | A Linux VPS with TUN, a reachable UDP port and a compatible MQVPN server. The steps below install the matching 0.20.0 release on Ubuntu 22.04+ or Debian 12+ on AMD64 or ARM64. |

## Install on the router in one command

Run this over SSH as root in Entware. The command installs the **client and the panel on the router**. The VPS needs the separate server setup below.

```sh
(t=$(mktemp) && trap 'rm -f "$t"' EXIT && curl -qfsSL --retry 3 https://raw.githubusercontent.com/Zhanchuraev/OpenMPTCProuterKeen/v0.2.0/install.sh -o "$t" && sh "$t")
```

The installer checks the release archive’s SHA-256 and starts the panel at `127.0.0.1:8098`. Open the SSH tunnel from your computer, replacing the example router address and SSH port with yours.

```sh
ssh -p 222 -o ExitOnForwardFailure=yes -L 127.0.0.1:8098:127.0.0.1:8098 root@192.168.1.1
```

Keep the SSH session open and open the [panel](http://127.0.0.1:8098/). On first use, choose a username and enter your password twice (10–128 characters). Existing installations keep their account after an update.

For direct access from a trusted LAN, pass the router’s private address using `--listen`. For example, with a router LAN address of `192.168.1.1`, use the installer command below. The private IPv4 listener accepts clients from its own interface subnet. Direct browser access uses HTTP. SSH forwarding encrypts the connection to the router.

```sh
(t=$(mktemp) && trap 'rm -f "$t"' EXIT && curl -qfsSL --retry 3 https://raw.githubusercontent.com/Zhanchuraev/OpenMPTCProuterKeen/v0.2.0/install.sh -o "$t" && sh "$t" --listen 192.168.1.1:8098)
```

## Server setup on Ubuntu or Debian

These instructions are for a **fresh, dedicated VPS**. The server package installs a systemd service and configures forwarding, FORWARD rules and masquerading. On a shared VPS running another VPN, custom firewall rules or containers, check for conflicts in UDP ports, client prefixes, forwarding rules and the outbound interface first. Preserve existing keys and settings in `/etc/mqvpn/server.conf` when maintaining an existing server. [Upstream server package notes](https://github.com/mp0rta/mqvpn/blob/v0.20.0/packaging/server/README.Debian)

**1. Choose a TLS name.** If you have a certificate and private key, point the server configuration’s `[TLS]` section at the chain and key. For a fresh VPS, the following command creates a self-signed pair with a DNS subject alternative name. Replace `vpn.example.org` with your chosen hostname. The block expects both file paths to be free and exits if either exists.

```bash
TLS_NAME=vpn.example.org
sudo env TLS_NAME="$TLS_NAME" sh -eu <<'CERT'
umask 077
install -d -m 700 /etc/mqvpn
cd /etc/mqvpn
for f in server.crt server.key; do test ! -e "$f" && test ! -L "$f" || exit 1; done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj "/CN=$TLS_NAME" -addext "subjectAltName=DNS:$TLS_NAME" -keyout server.key -out server.crt
CERT
```

**2. Install both packages from the official release.** This example uses UDP port 4433 and client subnet `10.83.0.0/24`. Choose an available UDP port and a subnet that does not overlap your router networks, VPS networks or other VPNs. Run this block in Bash on the VPS. [MQVPN 0.20.0](https://github.com/mp0rta/mqvpn/releases/tag/v0.20.0)

```bash
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cd "$work"
  version=0.20.0
  arch=$(dpkg --print-architecture)
  case "$arch" in amd64|arm64) ;; *) echo "Unsupported: $arch" >&2; exit 1 ;; esac
  url="https://github.com/mp0rta/mqvpn/releases/download/v$version"
  client="mqvpn_${version}_${arch}.deb"
  server="mqvpn-server_${version}_${arch}.deb"
  for file in SHA256SUMS "$client" "$server"; do curl -qfSL "$url/$file" -o "$file"; done
  echo '96a4535d208bb54983f4b298cd037bb7250260c7d77cb7d1552f8999ef35feb6  SHA256SUMS' | sha256sum -c -
  awk -v a="$client" -v b="$server" '$2==a || $2==b' SHA256SUMS > chosen.sha256
  test "$(wc -l < chosen.sha256)" -eq 2
  sha256sum --strict -c chosen.sha256
  sudo env MQVPN_PORT=4433 MQVPN_SUBNET=10.83.0.0/24 apt-get install "./$client" "./$server"
)
```

**3. Check connectivity and the service.** Allow inbound UDP to the chosen port in the host firewall and your cloud provider’s security rules. When restricting sources, account for the public egress IP of each ISP and any changes to dynamic addresses. Internet egress requires IP forwarding, transit from the tunnel and return traffic, plus either masquerading on the VPS internet interface or a return route to the client subnet. The upstream systemd unit prepares the NAT rules when it starts. [Upstream network setup script](https://github.com/mp0rta/mqvpn/blob/v0.20.0/scripts/mqvpn-server-nat.sh)

```sh
sudo systemctl status mqvpn-server --no-pager
sudo ss -lunp
sudo mqvpn-server-info
```

The last command displays the access key. Enter it as the panel’s **MQVPN authentication key**. Enter the DNS SAN as the **TLS server name**. For the self-signed example, paste the output of `sudo cat /etc/mqvpn/server.crt` under **Trusted certificate**. Keep the private `server.key` on the VPS. For a publicly trusted certificate, install the Entware `ca-bundle` on the router.

**4. Check server modes.** In `/etc/mqvpn/server.conf`, check `AllowClientScheduler = true` under `[Multipath]` and `Enabled = true` under `[Hybrid]`. These options let the server accept the client’s download scheduler request and negotiate hybrid TCP. After editing the configuration run `sudo systemctl restart mqvpn-server`. [MQVPN configuration reference](https://github.com/mp0rta/mqvpn/blob/v0.20.0/website/guide/configuration.md)

## Connect and verify

1. Open **Internet → MQVPN connection**. Enter the VPS details, select your ISP interfaces and save.
2. Open **Status → System monitor** and select **Start**. **Connected** means the client has brought up the TUN interface. Use the bundled SOCKS5 helper and an HTTP request to check internet egress.
3. Test each ISP separately, then measure combined throughput and recovery from a single-path failure using your own uplinks. RTT, loss, router CPU and VPS limits affect the result. [SOCKS5 test and troubleshooting](docs/PANEL.en.md)

Panel checks include first-time account creation, saving three uplinks, language switching and the mobile layout. The repository includes Go tests and an isolated ARM64 network test. Completed build checks are visible in [GitHub Actions](https://github.com/Zhanchuraev/OpenMPTCProuterKeen/actions). Test your actual VPS reachability, ISP failover and throughput on your installation.

### Device routing policy

After you configure the tunnel, run this command over SSH on the router:

```sh
sh /opt/lib/omrkeen/current/policy.sh enable
```

In the Keenetic web interface, open **Connection policies → Policy bindings** and assign the **OpenMPTCProuterKeen** policy to a client. Each device is assigned by its owner. If all paths to the VPS go down, that client’s internet access waits for the tunnel to recover. [Configuration and test procedure](docs/PANEL.en.md#assign-a-device-to-the-tunnel)

### SOCKS5

For ongoing application access, enable the SOCKS5 helper **on the router**. The service remembers the choice across starts. Local endpoint `127.0.0.1:1089` must be free.

```sh
/opt/etc/init.d/S96omrkeen socks-on
```

Forward the port from **your computer** over SSH, then configure the application to use SOCKS5 at `127.0.0.1:1089`. Press Ctrl+C to close the SSH forward. To stop the helper and disable its autostart, run `/opt/etc/init.d/S96omrkeen socks-off` on the router.

```sh
ssh -p 222 -N -o ExitOnForwardFailure=yes -L 127.0.0.1:1089:127.0.0.1:1089 root@192.168.1.1
```

For a direct test from a trusted LAN, you can start a standalone helper **on the router** with the router’s private LAN address and one permitted client IPv4. For example, with router `192.168.1.1` and test computer `192.168.1.20`, run `/opt/sbin/omrkeen-socks -listen 192.168.1.1:1090 -allow 192.168.1.20` and configure the application to use `192.168.1.1:1090`. Choose a free port and an explicit local address. The helper accepts TCP to public IPv4 destinations and uses the router’s DNS.

## Remove in one command

If you used the connection policy, reassign its devices and network segments to their previous policies in the Keenetic web interface first. The uninstaller stops before shutting down the service if the policy still has bindings.

```sh
/opt/sbin/omrkeen-uninstall
```

This stops the service and removes the project's router files, including its account, saved key and profile. Stop a manually started SOCKS5 helper first. VPS packages and configuration have a separate lifecycle.

## Build from source

The panel requires Go 1.24+ and this repository. Packaging uses Python 3.10+. Build the transport on x86-64 Linux. Install the tools listed in the [engine build notes](engine/README.md), then run these commands from the repository root.

```bash
go test ./...
bash engine/build-arm64.sh "$PWD/dist-engine"
tar -C dist-engine -czf mqvpn-linux-arm64.tar.gz .
python3 packaging/build-release.py --engine mqvpn-linux-arm64.tar.gz --version v0.2.0 --out dist
```

Pinned MQVPN, xquic, BoringSSL, lwIP, libevent and toolchain revisions are listed in the [engine build notes](engine/README.md). The Keenetic adaptation takes the selected interface’s source IPv4 address into account when creating each path. Distribute the panel, font and transport dependency licenses with the package. [Third-party notices](THIRD_PARTY.md)
