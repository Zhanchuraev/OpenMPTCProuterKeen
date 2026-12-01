//go:build linux

// Command omrkeen-socks forwards explicitly selected TCP applications through
// the managed tunnel. The kernel binds every outbound connection to that TUN.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

const tunnel = "omrkeen0"

var special = func() []netip.Prefix {
	var list []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"} {
		list = append(list, netip.MustParsePrefix(s))
	}
	return list
}()

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.Is4() || !a.IsGlobalUnicast() {
		return false
	}
	for _, p := range special {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func bindTun(network, address string, c syscall.RawConn) error {
	var bindErr error
	if err := c.Control(func(fd uintptr) { bindErr = syscall.BindToDevice(int(fd), tunnel) }); err != nil {
		return err
	}
	return bindErr
}

func dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Control: bindTun, Timeout: 6 * time.Second}
	for _, addr := range addresses {
		if !public(addr) {
			continue
		}
		conn, e := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(addr.Unmap(), port).String())
		if e == nil {
			return conn, nil
		}
		err = e
	}
	if err == nil {
		err = errors.New("no public IPv4")
	}
	return nil, err
}

func respond(c net.Conn, code byte) { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }

func request(c net.Conn) (string, uint16, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:2]); err != nil {
		return "", 0, err
	}
	if h[0] != 5 || h[1] == 0 {
		return "", 0, errors.New("invalid greeting")
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", 0, err
	}
	supported := false
	for _, m := range methods {
		if m == 0 {
			supported = true
		}
	}
	if !supported {
		c.Write([]byte{5, 255})
		return "", 0, errors.New("unsupported authentication")
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", 0, err
	}
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return "", 0, err
	}
	if h[0] != 5 || h[1] != 1 || h[2] != 0 {
		respond(c, 7)
		return "", 0, errors.New("CONNECT required")
	}
	var name string
	switch h[3] {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", 0, err
		}
		name = netip.AddrFrom4(b).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(c, length[:]); err != nil {
			return "", 0, err
		}
		if length[0] == 0 {
			return "", 0, errors.New("empty name")
		}
		b := make([]byte, int(length[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return "", 0, err
		}
		name = string(b)
	default:
		respond(c, 8)
		return "", 0, errors.New("IPv4 or DNS name required")
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(p[:])
	if port == 0 {
		return "", 0, errors.New("port zero")
	}
	return name, port, nil
}

func copyStream(dst, src *net.TCPConn, done chan<- struct{}) {
	_, _ = io.Copy(dst, src)
	dst.CloseWrite()
	done <- struct{}{}
}

func handle(c *net.TCPConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	name, port, err := request(c)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	remote, err := dial(ctx, name, port)
	cancel()
	if err != nil {
		respond(c, 4)
		return
	}
	upstream := remote.(*net.TCPConn)
	defer upstream.Close()
	respond(c, 0)
	c.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go copyStream(upstream, c, done)
	go copyStream(c, upstream, done)
	<-done
	// Give the peer time to deliver the final data after an orderly half-close.
	select {
	case <-done:
	case <-time.After(60 * time.Second):
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:1089", "IPv4 LAN or loopback address:port")
	allow := flag.String("allow", "", "one permitted LAN client IPv4 (required for LAN binding)")
	flag.Parse()
	ap, err := netip.ParseAddrPort(*listen)
	if err != nil || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsLoopback() && !ap.Addr().IsPrivate()) {
		log.Fatal("specify an explicit loopback or private IPv4 listener")
	}
	allowed, e := netip.ParseAddr(*allow)
	if !ap.Addr().IsLoopback() && (e != nil || !allowed.Is4() || !allowed.IsPrivate()) {
		log.Fatal("LAN binding requires -allow with one private client IPv4")
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IP(ap.Addr().AsSlice()), Port: int(ap.Port())})
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	fmt.Fprintln(os.Stderr, "SOCKS5/TCP", net.JoinHostPort(ap.Addr().String(), strconv.Itoa(int(ap.Port()))), "via", tunnel)
	slots := make(chan struct{}, 32)
	for {
		c, err := l.AcceptTCP()
		if err != nil {
			log.Fatal(err)
		}
		source := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		if !(ap.Addr().IsLoopback() && source.IsLoopback()) && source != allowed {
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); handle(c) }()
		default:
			c.Close()
		}
	}
}
