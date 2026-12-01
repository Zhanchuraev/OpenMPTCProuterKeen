package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const tunName = "omrkeen0"

type Path struct {
	Interface string `json:"interface"`
	Label     string `json:"label"`
}

type Profile struct {
	Server     string `json:"server"`
	ServerName string `json:"serverName"`
	Scheduler  string `json:"scheduler"`
	Paths      []Path `json:"paths"`
}

type Config struct {
	Profile
	AuthKey     string `json:"authKey"`
	Certificate string `json:"certificate"`
}
type ConfigInput struct {
	Profile
	AuthKey     string  `json:"authKey"`
	Certificate *string `json:"certificate"`
}
type PublicConfig struct {
	Profile
	HasAuthKey  bool   `json:"hasAuthKey"`
	Certificate string `json:"certificate"`
}

func (c Config) public() PublicConfig { return PublicConfig{c.Profile, c.AuthKey != "", c.Certificate} }

type NetworkInterface struct {
	Name string   `json:"name"`
	Up   bool     `json:"up"`
	IPv4 []string `json:"ipv4"`
}

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validEndpoint(s string) bool {
	h, p, err := net.SplitHostPort(s)
	ip, parseErr := netip.ParseAddr(h)
	port, portErr := strconv.Atoi(p)
	return err == nil && parseErr == nil && ip.Is4() && ip.IsGlobalUnicast() && portErr == nil && port > 0 && port <= 65535 && strconv.Itoa(port) == p
}
func (c Config) validate(ifs []NetworkInterface) error {
	if !validEndpoint(c.Server) {
		return errors.New("Укажите IPv4 и UDP-порт сервера в формате IP:порт.")
	}
	if len(c.ServerName) > 253 || net.ParseIP(c.ServerName) != nil {
		return errors.New("Укажите доменное имя из TLS-сертификата сервера.")
	}
	for _, l := range strings.Split(c.ServerName, ".") {
		if !dnsLabel.MatchString(l) {
			return errors.New("Некорректное доменное имя TLS.")
		}
	}
	if !slices.Contains([]string{"wlb", "minrtt", "wlb_udp_pin"}, c.Scheduler) {
		return errors.New("Неизвестный алгоритм распределения.")
	}
	if len(c.Paths) < 1 || len(c.Paths) > 8 {
		return errors.New("Выберите от одного до восьми интерфейсов.")
	}
	seen := map[string]bool{}
	for _, p := range c.Paths {
		if !interfaceName.MatchString(p.Interface) || p.Interface == "lo" || p.Interface == tunName || seen[p.Interface] {
			return fmt.Errorf("Недоступный или повторяющийся интерфейс %q.", p.Interface)
		}
		// At save time require a known interface. A saved USB WAN may be
		// physically absent when Entware starts and appear later.
		if ifs != nil && !slices.ContainsFunc(ifs, func(n NetworkInterface) bool { return n.Name == p.Interface }) {
			return fmt.Errorf("Недоступный или повторяющийся интерфейс %q.", p.Interface)
		}
		if utf8.RuneCountInString(p.Label) > 64 || strings.IndexFunc(p.Label, unicode.IsControl) >= 0 {
			return errors.New("Название канала должно содержать до 64 печатных символов.")
		}
		seen[p.Interface] = true
	}
	if len(c.AuthKey) == 0 || len(c.AuthKey) > 255 || strings.IndexFunc(c.AuthKey, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return errors.New("Укажите ключ MQVPN из 1–255 печатных символов ASCII без пробелов.")
	}
	if len(c.Certificate) > 32768 {
		return errors.New("Сертификат слишком большой.")
	}
	data := bytes.TrimSpace([]byte(c.Certificate))
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return errors.New("Ожидается публичный сертификат в формате PEM.")
	}
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return errors.New("Ожидается публичный сертификат в формате PEM.")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return errors.New("Некорректный PEM-сертификат.")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return errors.New("Некорректный сертификат X.509.")
		}
		data = bytes.TrimSpace(rest)
	}
	return nil
}

func interfaces() ([]NetworkInterface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	found := []NetworkInterface{}
	for _, v := range all {
		if v.Flags&net.FlagLoopback != 0 || v.Name == tunName || !interfaceName.MatchString(v.Name) {
			continue
		}
		entry := NetworkInterface{Name: v.Name, Up: v.Flags&net.FlagUp != 0, IPv4: []string{}}
		addrs, _ := v.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && p.Addr().Is4() {
				entry.IPv4 = append(entry.IPv4, p.Addr().String())
			}
		}
		found = append(found, entry)
	}
	return found, nil
}

func engineConfig(c Config) map[string]any {
	names := make([]string, 0, len(c.Paths))
	for _, p := range c.Paths {
		names = append(names, p.Interface)
	}
	return map[string]any{
		"mode": "client", "server_addr": c.Server, "tls_server_name": c.ServerName, "auth_key": c.AuthKey,
		"paths": names, "scheduler": c.Scheduler, "request_server_scheduler": true,
		"tun_name": tunName, "manage_routes": false, "kill_switch": false, "insecure": false, "dns": []string{},
		"hybrid": map[string]bool{"enabled": true}, "reorder": map[string]bool{"enabled": true}, "reconnect": true, "log_level": "info",
	}
}
