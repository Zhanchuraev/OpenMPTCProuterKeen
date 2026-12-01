# Managing your connection with OpenMPTCProuterKeen

[Русский](PANEL.ru.md) · [Installation and removal](../README.md)

The panel connects one or more Keenetic internet uplinks to your MQVPN server. Before you start, find the server’s IPv4 address, UDP port, certificate hostname and shared MQVPN key. Each selected uplink needs UDP connectivity to the server. Internet access through the VPS also requires forwarding on that VPS.

## Open the panel and sign in

A default installation listens on `127.0.0.1:8098` on the router. Run this command in a terminal on your computer. Replace the example router address, SSH port and username with yours.

```sh
ssh -p 222 -o ExitOnForwardFailure=yes -L 127.0.0.1:8098:127.0.0.1:8098 root@192.168.1.1
```

1. In the SSH session, run `/opt/sbin/omrkeen setup-code`. Keep the session open.
2. Open the [panel](http://127.0.0.1:8098/) on the same computer. If local port 8098 is occupied, change the **first** `8098` in the command to `18098`, then open `http://127.0.0.1:18098/`.
3. Enter the setup code, choose a username and enter the password twice. The username accepts up to 48 Latin letters, digits or `._-`. The password must have 12 to 128 characters.
4. Select **Create account**. Subsequent sign-ins use your panel username and password.

If you set a private router IPv4 address using the installer’s `--listen` option, open the address the installer printed from a computer in that interface’s subnet. The panel checks the client’s source address. Direct access uses HTTP. SSH forwarding encrypts the connection between your computer and the router.

Use **RU / EN** on the sign-in screen or in the panel header. Initially the panel uses Russian for a Russian browser locale and English otherwise. Your language choice and light or dark theme are saved in that browser.

## Configure the server

Go to **Internet → MQVPN connection**.

| Field | Value |
|---|---|
| Server IPv4 address and UDP port | Enter the IPv4 address and UDP port on which MQVPN listens. `203.0.113.1:4433` is an example of the expected format. |
| TLS server name | Enter a DNS name from the server certificate, such as `vpn.example.org`. The client sends UDP to the configured IPv4 address and verifies the certificate against this hostname. |
| MQVPN authentication key | Use the server’s shared key, 1–255 printable ASCII characters without spaces. The input clears after saving. Leaving it blank on the next save keeps the stored key. |
| Trusted certificate | Expand this section for a private CA or self-signed certificate. Paste the public PEM certificate. An empty field uses Entware’s root CA bundle at `/opt/etc/ssl/certs/ca-certificates.crt`. |

## Select uplinks and a scheduler

1. Under **Internet uplinks**, choose the Linux interface for the first ISP. Match the interface name and IPv4 address to the router’s WAN configuration. Choose the ISP-facing interface. The list may also include LAN bridges and interfaces belonging to other VPNs.
2. Set an **Uplink name**, such as “Broadband”, “LTE” or “5 GHz Wi-Fi”. This name appears in the monitor. Select **Add uplink** for each additional ISP. The panel accepts one to eight distinct interfaces. A Wireless ISP connection to another Wi-Fi network can participate when it can reach the VPS over UDP.
3. Select a scheduler. **Load balancing** (`wlb`) distributes traffic across available paths according to their quality. **Load balancing with UDP pinning** (`wlb_udp_pin`) keeps each UDP flow on a single path. **Lowest latency** (`minrtt`) prefers the available path with the lowest round-trip time.
4. Select **Save settings**, open **Status → System monitor** and select **Start**. To edit an active tunnel, select **Stop**, change and save its settings, then start the tunnel again.

The row order controls the display order. The selected MQVPN scheduler determines path use. A selected cellular link may consume data alongside wired broadband even when Keenetic gives it backup priority. If a path fails, MQVPN can carry traffic over the remaining healthy paths. If every path fails, the client tries to reconnect. Allow time for detection and recovery. [MQVPN multipath guide](https://github.com/mp0rta/mqvpn/blob/v0.20.0/website/guide/multipath.md)

## Read the system monitor

| Indicator | Meaning |
|---|---|
| Connecting | The MQVPN process is running. The panel is waiting for the configured tunnel interface. |
| Connected | The managed client has an active `omrkeen0` interface with an IPv4 address. Use the request below to test internet access through the VPS. |
| Started at | Time the panel started the current client process. |
| Received / Sent | Traffic counters for the current TUN interface, in decimal KB, MB and GB. |
| MQVPN path | Client telemetry for this individual path. “Interface down” refers to the local interface. “Awaiting telemetry” means a recent measurement for the path is still pending. |
| RTT and per-path traffic | Smoothed round-trip time to the VPS and received/sent bytes for the individual path. Control traffic and protocol overhead can produce different totals from the tunnel counters. |

The visible tab refreshes about every five seconds. The client publishes individual path measurements less often. **Refresh** reads the latest available values immediately.

## Test internet access through the tunnel

The panel creates a dedicated `omrkeen0` interface. Installation and normal startup preserve the router’s default routes, DNS, XKeen and Tailscale settings. For an initial test, direct one TCP application through the bundled SOCKS5 helper.

1. Wait for **Connected**. If the router already has `socks-on` enabled, use the SSH forward in [SOCKS5](../README.en.md#socks5). For a temporary helper when the port is free, run the following command in a new terminal on your computer using your SSH details. It starts the helper on the router and forwards its port to your computer.

   ```sh
   ssh -p 222 -o ExitOnForwardFailure=yes -L 127.0.0.1:1089:127.0.0.1:1089 root@192.168.1.1 /opt/sbin/omrkeen-socks
   ```

2. In another terminal, run a request. In Windows PowerShell use `curl.exe`.

   ```sh
   curl --noproxy localhost --proxy socks5h://127.0.0.1:1089 --max-time 20 -I https://example.org/
   ```

3. Check the HTTP response and the tunnel counters. To verify the exit IP, request a service that displays the caller’s address through the same SOCKS5 proxy and compare its answer with the public VPS egress address. The helper accepts TCP connections to public IPv4 destinations, resolves hostnames with the router’s DNS and binds outgoing connections to `omrkeen0`. Close the helper’s SSH session when finished testing.

For a failover test, use a separate test device. Verify that each ISP can reach your MQVPN server on its own. Enable multiple paths, repeat the request, then briefly disconnect **one** uplink. Keep the router’s management connection available. Compare the path state and the time it takes requests to succeed again. To measure aggregation, benchmark individual uplinks and the combined tunnel against the same server. RTT, loss, UDP restrictions, router CPU and VPS bandwidth affect the result.

## Recover access

From SSH, stop the panel, reset the administrator account, start the panel and get a new setup code. Stopping the service interrupts the active MQVPN tunnel. It preserves the VPS profile and uplink list. Open the panel and create a new account.

```sh
/opt/etc/init.d/S96omrkeen stop && /opt/sbin/omrkeen reset-admin && /opt/etc/init.d/S96omrkeen start && /opt/sbin/omrkeen setup-code
```

For TLS verification errors, check the hostname, server certificate, trusted CA and router clock. For authentication errors, compare the shared key with the server’s configuration. If an interface is up but path telemetry stays empty, check UDP reachability to the server IPv4 and port through that particular ISP. A successful visit to an HTTPS website checks a different protocol.
