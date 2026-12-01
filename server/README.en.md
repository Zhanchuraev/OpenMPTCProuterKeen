# Shared VPS with existing VPNs

[Русский](README.md) · [Dedicated VPS setup](../README.en.md)

MQVPN can run in a separate Linux network namespace on a multi-service host. The namespace has its own interfaces, routes, firewall and forwarding settings. The `pasta` executable from the `passt` package binds one external UDP port and provides IPv4 egress. The host retains its routes and its current `net.ipv4.ip_forward` setting. This layout uses Linux, MQVPN 0.20.0, nftables, iproute2, Python 3 and `/dev/net/tun`.

### Setup

1. Choose an unused namespace name, UDP port, TUN interface name and IPv4 pool. Check all VPS, router and VPN routes for overlaps. Read the actual uplink and connected prefix with `ip -4 addr`. Save the current routes, firewall and service state.
2. Provision a separate MQVPN server configuration with a UDP listener, the selected pool and TUN name, a TLS certificate with a DNS SAN, the TLS private key, a random PSK, hybrid mode and `allow_client_scheduler`. Leave `control_listen` unset. The panel reads router-side statistics. The server journal and namespace nftables counters provide server diagnostics. Use a root-owned `0700` directory and `0600` permissions for secrets. Give the router only its PSK and the public certificate.
3. Create the namespace and bring up loopback. Run `pasta` as a separately supervised process. In this example, `NS`, `WAN_IF`, `WAN_IP` and `PORT` hold your choices. The process needs privileges to enter the namespace and configure the TAP. Check the flags with `pasta --help` for your installed version.

```sh
ip netns add "$NS"
ip -n "$NS" link set lo up
pasta --runas 0:0 -4 -f --netns "$NS" --config-net -I omrwan0 -i "$WAN_IF" -m 1500 \
  --no-map-gw -t none -T none -U none -u "$WAN_IP/$PORT"
```

4. Wait for `ip -n "$NS" route show default` to report `omrwan0`. Generate and review the firewall rules below using your actual network parameters. Add other protected infrastructure or service CIDRs with repeated `--deny CIDR` arguments. Load the policy **inside the dedicated namespace**.

```sh
python3 namespace-firewall.py --host-network 203.0.113.0/24 \
  --pool 10.77.0.0/28 --tunnel-ip 10.77.0.1 --port "$PORT" > namespace.nft
ip netns exec "$NS" nft --check -f namespace.nft
ip netns exec "$NS" nft -f namespace.nft
ip netns exec "$NS" sysctl -w net.ipv4.ip_forward=1
ip netns exec "$NS" mqvpn --config /etc/mqvpn-isolated/server.json
```

5. Add one scoped inbound UDP exception to your existing host firewall for the real external IPv4 and interface. A source-IP allowlist will drop a mobile uplink when its provider changes its public address. TLS and a strong per-client PSK authenticate the endpoint. Test a handshake and actual traffic from the router.

### Filtering and recovery

IP packets from the TUN cross the `forward` chain. The server opens its own outbound TCP sockets in hybrid mode, so the `output` chain protects that path too. The rules protect local VPS addresses, infrastructure, private ranges and metadata addresses. Retain the MQVPN built-in private address ACL. This recipe targets IPv4 egress. [MQVPN hybrid mode](https://github.com/mp0rta/mqvpn/blob/v0.20.0/website/guide/hybrid-mode.md)

For boot persistence, supervise both processes together under systemd. Wait for the `pasta` route before applying the firewall, report readiness after the MQVPN UDP socket opens and stop both processes if either exits. Test a restart, namespace cleanup on stop and service enablement. To roll back, stop the service, remove its single host UDP exception and delete its own namespace after its processes exit. Restore only that service’s files.
