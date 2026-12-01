package main

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
)

// A listener on a private destination can still receive packets routed from other
// segments. Limit direct private-LAN management to the listener's own subnet.
// Loopback-only and explicitly selected overlay listeners use their network ACL.
func managementHandler(host string, next http.Handler) (http.Handler, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil, err
	}
	if !addr.Is4() || !addr.IsPrivate() {
		return restrictManagement(netip.Prefix{}, next), nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, local := range addrs {
		p, err := netip.ParsePrefix(local.String())
		if err != nil || p.Addr() != addr {
			continue
		}
		return restrictManagement(p.Masked(), next), nil
	}
	return nil, fmt.Errorf("panel listener %s has no local subnet", host)
}

func restrictManagement(lan netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// First ownership is granted only over loopback or the selected LAN.
		// Overlay management keeps its usual ACL once an account exists.
		if lan.IsValid() || r.URL.Path == "/api/setup" {
			peer, err := netip.ParseAddrPort(r.RemoteAddr)
			source := peer.Addr().Unmap()
			if err != nil || !(source.IsLoopback() || lan.Contains(source)) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
