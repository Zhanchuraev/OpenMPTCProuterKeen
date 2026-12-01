#!/usr/bin/env python3
"""Print an IPv4 MQVPN namespace firewall to stdout; never apply rules."""
import argparse
import ipaddress
import re
import sys


RESERVED = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
)


def local_name(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", value) or value == "lo":
        raise argparse.ArgumentTypeError("expected a non-loopback Linux interface name")
    return value


def port(value):
    result = int(value)
    if result < 1 or result > 65535:
        raise argparse.ArgumentTypeError("expected a port from 1 to 65535")
    return result


def render(args):
    protected = ipaddress.collapse_addresses([
        *(ipaddress.IPv4Network(cidr) for cidr in RESERVED),
        args.host_network, args.pool, *args.deny,
    ])
    networks = ", ".join(str(network) for network in protected)
    return f"""table inet omrkeen {{
 set protected4 {{
  type ipv4_addr
  flags interval
  elements = {{ {networks} }}
 }}
 chain input {{
  type filter hook input priority filter; policy drop;
  iifname "lo" accept
  ct state invalid drop
  ct state established,related accept
  iifname "{args.uplink}" udp dport {args.port} accept
  iifname "{args.tun}" ip saddr {args.pool} ip daddr {args.tunnel_ip} icmp type echo-request limit rate 20/second accept
 }}
 chain output {{
  type filter hook output priority filter; policy accept;
  ct state new meta l4proto tcp ip daddr @protected4 counter reject with tcp reset
  ct state new meta nfproto ipv6 meta l4proto tcp counter reject with tcp reset
 }}
 chain forward {{
  type filter hook forward priority filter; policy drop;
  ct state invalid drop
  iifname "{args.tun}" ip daddr @protected4 counter drop
  iifname "{args.tun}" oifname "{args.uplink}" ip saddr {args.pool} counter accept
  iifname "{args.uplink}" oifname "{args.tun}" ip daddr {args.pool} ct state established,related accept
 }}
 chain natpost {{
  type nat hook postrouting priority srcnat; policy accept;
  ip saddr {args.pool} oifname "{args.uplink}" masquerade
 }}
}}"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-network", required=True, type=ipaddress.IPv4Network,
                        help="connected subnet of the real VPS uplink")
    parser.add_argument("--pool", required=True, type=ipaddress.IPv4Network,
                        help="MQVPN client IPv4 subnet")
    parser.add_argument("--tunnel-ip", required=True, type=ipaddress.IPv4Address,
                        help="MQVPN server tunnel IPv4")
    parser.add_argument("--port", required=True, type=port, help="MQVPN public UDP port")
    parser.add_argument("--deny", action="append", default=[], type=ipaddress.IPv4Network,
                        help="additional infrastructure CIDR to block (repeatable)")
    parser.add_argument("--uplink", default="omrwan0", type=local_name)
    parser.add_argument("--tun", default="omrsv0", type=local_name)
    args = parser.parse_args()
    if args.uplink == args.tun or args.host_network.overlaps(args.pool):
        parser.error("uplink and tunnel interfaces and subnets must be distinct")
    if args.tunnel_ip not in args.pool or args.tunnel_ip in (
        args.pool.network_address, args.pool.broadcast_address
    ):
        parser.error("tunnel IP must be a usable address in the client pool")
    if args.host_network.prefixlen == 0:
        parser.error("host-network must be the connected subnet, not a default route")
    sys.stdout.buffer.write((render(args) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
