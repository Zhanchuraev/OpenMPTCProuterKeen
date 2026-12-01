//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxServiceLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "instance.lock")
	unlock, err := lockInstance(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if release, err := lockInstance(path); err == nil {
		release()
		t.Fatal("second server acquired the same state")
	}

	nets, err := interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(nets) == 0 {
		t.Skip("test needs a non-loopback interface")
	}
	bin := filepath.Join(dir, "client-fixture")
	// No network activity; the fixture only validates arguments and signal handling.
	script := "#!/bin/sh\n[ \"$1\" = --config ] && [ -f \"$2\" ] && [ -r \"$SSL_CERT_FILE\" ] || exit 1\nexec sleep 20\n"
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	e, err := newEngine(dir, bin)
	if err != nil {
		t.Fatal(err)
	}
	c := testConfig()
	c.Paths = []Path{{Interface: nets[0].Name}}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if _, err := e.save(ConfigInput{c.Profile, c.AuthKey, &ca}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.save(ConfigInput{Profile: c.Profile}); err != nil {
		t.Fatal(err)
	}
	if pub := e.publicConfig(); !pub.HasAuthKey || strings.TrimSpace(pub.Certificate) != strings.TrimSpace(ca) {
		t.Fatal("settings lost when secrets omitted")
	}
	if err := e.start(); err != nil {
		t.Fatal(err)
	}
	defer e.stop()
	if _, err := e.save(ConfigInput{Profile: c.Profile}); err == nil {
		t.Fatal("changed live settings")
	}
	if err := e.start(); err != nil {
		t.Fatal("non-idempotent start", err)
	}
	for _, name := range []string{"runtime.json", "trust.pem", "profile.json"} {
		s, err := os.Stat(filepath.Join(dir, name))
		if err != nil || s.Mode().Perm() != 0600 {
			t.Fatal(name, err)
		}
	}
	st, err := e.status()
	if err != nil || !st.Running || st.Connected {
		t.Fatal(st, err)
	}
	if err := e.stop(); err != nil {
		t.Fatal(err)
	}
	if err := e.stop(); err != nil {
		t.Fatal("non-idempotent stop", err)
	}
	for _, name := range []string{"runtime.json", "trust.pem"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatal("runtime material left behind", name, err)
		}
	}
	s, err := e.status()
	if err != nil || s.Running || s.State != "stopped" {
		t.Fatal(s, err)
	}
}
