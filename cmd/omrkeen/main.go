package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed web
var assets embed.FS
var version = "dev"

func listenHost(s string) (string, error) {
	h, p, err := net.SplitHostPort(s)
	ip, ipErr := netip.ParseAddr(h)
	port, pErr := strconv.Atoi(p)
	// Management must bind one explicit local address (including CGNAT).
	// Wildcards, multicast and public addresses are intentionally excluded.
	if err != nil || pErr != nil || port < 1 || port > 65535 || ipErr != nil || !(ip.IsPrivate() || ip.IsLoopback() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip)) {
		return "", errors.New("укажите локальный IP и порт панели")
	}
	return h, nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: omrkeen serve | validate-listen | setup-code | reset-admin | version")
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Println("OpenMPTCProuterKeen", version)
		return nil
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := f.String("state", "/opt/etc/omrkeen", "private data directory (0700)")
	bind := f.String("listen", "127.0.0.1:8098", "management address")
	enginePath := f.String("engine", "/opt/sbin/mqvpn", "absolute path to the project MQVPN engine")
	auto := f.Bool("start-saved", false, "start the saved tunnel after the panel starts")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	if args[0] == "validate-listen" {
		_, err := listenHost(*bind)
		return err
	}
	if err := privateDir(*dir); err != nil {
		return err
	}
	if args[0] == "setup-code" {
		if _, err := os.Stat(filepath.Join(*dir, "account.json")); err == nil {
			return errors.New("учётная запись уже настроена")
		} else if !absent(err) {
			return err
		}
		b, err := os.ReadFile(filepath.Join(*dir, "setup-code"))
		if absent(err) {
			return errors.New("сначала запустите службу панели")
		}
		if err != nil {
			return err
		}
		fmt.Println(strings.TrimSpace(string(b)))
		return nil
	}
	if args[0] != "serve" && args[0] != "reset-admin" {
		return errors.New("unknown command")
	}
	unlock, err := lockInstance(filepath.Join(*dir, "panel.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if args[0] == "reset-admin" {
		for _, name := range []string{"setup-code", "account.json"} {
			if err := os.Remove(filepath.Join(*dir, name)); err != nil && !absent(err) {
				return err
			}
		}
		fmt.Println("Учётная запись сброшена. Запустите панель и выполните omrkeen setup-code.")
		return nil
	}
	if !filepath.IsAbs(*enginePath) {
		return errors.New("engine path must be absolute")
	}
	host, err := listenHost(*bind)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *bind)
	if err != nil {
		return err
	}
	defer ln.Close()
	e, err := newEngine(*dir, *enginePath)
	if err != nil {
		return err
	}
	// A crash can leave generated files. The saved profile is authoritative.
	for _, name := range []string{"runtime.json", "trust.pem"} {
		_ = os.Remove(filepath.Join(*dir, name))
	}
	a, err := newAuth(*dir)
	if err != nil {
		return err
	}
	web, err := fs.Sub(assets, "web")
	if err != nil {
		return err
	}
	handler, err := managementHandler(host, apiHandler(host, web, e, a))
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16384}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	errs := make(chan error, 1)
	go func() { errs <- srv.Serve(ln) }()
	if *auto {
		if err := e.start(); err != nil {
			e.mu.Lock()
			e.lastError = err.Error()
			e.mu.Unlock()
			log.Printf("saved tunnel: %v", err)
		}
	}
	defer e.stop()
	select {
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdown, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := srv.Shutdown(shutdown); err != nil {
			return err
		}
	}
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
