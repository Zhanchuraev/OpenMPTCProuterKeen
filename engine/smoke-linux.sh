#!/usr/bin/env bash
# Two disposable namespaces emulate three separate WAN links to one VPS.
# Requires root, native Linux, iproute2, ping, curl, openssl and Python 3.
set -euo pipefail
engine=$(realpath "${1:?Usage: smoke-linux.sh PATH_TO_MQVPN}")
scratch=$(mktemp -d)
umask 077
client=omrk-c-${BASHPID}
server=omrk-s-${BASHPID}
created=()
pids=()

cleanup() {
    code=$?
    trap - EXIT
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    if ((code)); then
        for log in "$scratch"/*.log; do [[ -f $log ]] && tail -30 "$log"; done
    fi
    for ns in "${created[@]}"; do ip netns del "$ns"; done
    rm -rf -- "$scratch"
    exit "$code"
}
trap cleanup EXIT

for ns in "$client" "$server"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
    ip netns exec "$ns" sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
provider_routes() {
    local id=$1
    ip -n "$client" route replace "10.80.$id.0/29" dev "wan$id" table "$((100 + id))"
    ip -n "$client" route replace 203.0.113.9/32 via "10.80.$id.1" dev "wan$id" table "$((100 + id))"
}
for id in 1 2 3; do
    ip -n "$client" link add "wan$id" type veth peer name "isp$id" netns "$server"
    ip -n "$client" address add "10.80.$id.2/29" dev "wan$id"
    ip -n "$server" address add "10.80.$id.1/29" dev "isp$id"
    ip -n "$client" link set "wan$id" up
    ip -n "$server" link set "isp$id" up
    provider_routes "$id"
    ip -n "$client" rule add pref "$((100 + id))" from "10.80.$id.0/29" table "$((100 + id))"
done
ip -n "$client" route add 203.0.113.9/32 via 10.80.1.1 dev wan1
ip -n "$server" address add 203.0.113.9/32 dev lo
# Start with the first interface absent and the second one disconnected.
ip -n "$client" link set wan1 down
ip -n "$client" link set wan1 name unplugged1
ip -n "$client" link set wan2 down
# Simulate a router administrator who disables IPv6 by default on new interfaces.
ip netns exec "$client" sysctl -qw net.ipv6.conf.default.disable_ipv6=1

cd "$scratch"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -keyout ca.key -out ca.pem -subj '/CN=MQVPN test root' \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign >/dev/null 2>&1
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout leaf.key -out leaf.csr -subj '/CN=vps.example.test' >/dev/null 2>&1
printf '%s\n' 'subjectAltName=DNS:vps.example.test' basicConstraints=CA:FALSE \
    keyUsage=digitalSignature extendedKeyUsage=serverAuth > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
    -extfile leaf.ext -out leaf.pem >/dev/null 2>&1
psk=$("$engine" --genkey)
cat >server.json <<JSON
{"mode":"server","listen":"203.0.113.9:4433","tun_name":"omrtest0","subnet":"10.90.0.0/24","subnet6":"fd00:ab::/112","cert_file":"$scratch/leaf.pem","key_file":"$scratch/leaf.key","auth_key":"$psk","control_listen":"127.0.0.1:9090"}
JSON
cat >client.json <<JSON
{"mode":"client","server_addr":"203.0.113.9:4433","tls_server_name":"vps.example.test","auth_key":"$psk","tun_name":"omrtest0","paths":["wan1","wan2","wan3"],"manage_routes":false,"kill_switch":false,"scheduler":"wlb"}
JSON
ip netns exec "$server" "$engine" --config "$scratch/server.json" >server.log 2>&1 &
pids+=($!)
ip netns exec "$client" env SSL_CERT_FILE="$scratch/ca.pem" "$engine" --config "$scratch/client.json" >client.log 2>&1 &
pids+=($!)

# Use the server's view of path validation alongside an actual data transfer.
wait_paths() {
    ip netns exec "$server" python3 - "$1" <<'PYTHON'
import json, socket, sys, time

expected = int(sys.argv[1])
deadline = time.monotonic() + 55
last = None
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", 9090), timeout=1) as conn:
            conn.sendall(b'{"cmd":"get_status"}\n')
            report = json.loads(conn.makefile().readline())
        last = sum(p["state_label"] == "active" for p in report["clients"][0]["paths"])
        if last == expected:
            print(f"{last} active QUIC paths")
            break
    except (OSError, ValueError, IndexError, KeyError):
        pass
    time.sleep(0.5)
else:
    sys.exit(f"expected {expected} active paths, last sample {last}")
PYTHON
}
wait_paths 1
test "$(ip netns exec "$client" sysctl -n net.ipv6.conf.default.disable_ipv6)" = 1
ip -n "$client" -6 address show dev omrtest0 | grep -q 'inet6 fd00:ab::'
if [[ -n $(ip -n "$client" route show default) ]]; then
    echo "Unexpected default route created by the engine" >&2
    exit 1
fi
mkdir www
dd if=/dev/urandom of=www/data bs=65536 count=4 status=none
ip netns exec "$server" python3 -m http.server 8080 --bind 10.90.0.1 --directory www >http.log 2>&1 &
pids+=($!)
transfer() {
    ip netns exec "$client" curl -4fsS --noproxy '*' --retry 4 --retry-connrefused \
        --max-time 12 --interface omrtest0 http://10.90.0.1:8080/data -o copy
    cmp copy www/data
}
transfer
ip -n "$client" link set unplugged1 name wan1
for id in 1 2; do
    ip -n "$client" link set "wan$id" up
    provider_routes "$id"
done
wait_paths 3
transfer
ip -n "$client" link set wan1 down
wait_paths 2
transfer
ip -n "$client" link set wan1 up
# Model the ISP installing its routes again after the link returns.
provider_routes 1
wait_paths 3
transfer
# Simulate a DHCP address change without loss of carrier.
ip -n "$client" addr del 10.80.2.2/29 dev wan2
ip -n "$client" addr add 10.80.2.3/29 dev wan2
provider_routes 2
for ((i = 0; i < 30; i++)); do
    if ip netns exec "$client" ss -uan | grep -q '10.80.2.3.*:'; then break; fi
    sleep 1
done
ip netns exec "$client" ss -uan | grep -q '10.80.2.3.*:'
wait_paths 3
transfer
echo 'Three-path transfer, loss of one WAN, recovery, and DHCP renewal passed.'
