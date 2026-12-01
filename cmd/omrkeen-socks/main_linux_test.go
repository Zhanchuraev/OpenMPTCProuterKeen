//go:build linux

package main

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestDestinationFilter(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "100.64.1.1", "192.168.9.9", "::1", "224.0.0.1", "0.1.2.3", "203.0.113.1"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatalf("allowed %s", ip)
		}
	}
	if !public(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public IPv4 rejected")
	}
}
func TestSOCKSConnect(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	server.SetDeadline(time.Now().Add(2 * time.Second))
	ready := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte{5, 1, 0})
		if err != nil {
			ready <- err
			return
		}
		ack := make([]byte, 2)
		_, err = io.ReadFull(client, ack)
		if err != nil || !bytes.Equal(ack, []byte{5, 0}) {
			ready <- io.ErrUnexpectedEOF
			return
		}
		_, err = client.Write(append(append([]byte{5, 1, 0, 3, 7}, []byte("a.b.org")...), 1, 187))
		ready <- err
	}()
	host, port, err := request(server)
	if err != nil || host != "a.b.org" || port != 443 {
		t.Fatalf("%v %v %v", host, port, err)
	}
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
}
