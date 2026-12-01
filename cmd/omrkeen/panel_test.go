package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func testConfig() Config {
	return Config{Profile: Profile{Server: "192.0.2.1:443", ServerName: "vpn.example.com", Scheduler: "wlb", Paths: []Path{{"eth0", "WAN A"}, {"wlan0", "WAN B"}}}, AuthKey: "fixture-key"}
}
func TestIsolatedProfile(t *testing.T) {
	nets := []NetworkInterface{{Name: "eth0"}, {Name: "wlan0"}}
	c := testConfig()
	if err := c.validate(nets); err != nil {
		t.Fatal(err)
	}
	generated := engineConfig(c)
	if generated["manage_routes"] != false || generated["insecure"] != false || generated["kill_switch"] != false || generated["tun_name"] != tunName || len(generated["dns"].([]string)) != 0 || len(generated["paths"].([]string)) != 2 {
		t.Fatal("unsafe or incomplete engine settings", generated)
	}
	pub, err := json.Marshal(c.public())
	if err != nil || strings.Contains(string(pub), c.AuthKey) {
		t.Fatal("PSK leaked")
	}
	for name, mutate := range map[string]func(*Config){
		"wildcard":           func(c *Config) { c.Server = "0.0.0.0:443" },
		"invalid port":       func(c *Config) { c.Server = "198.51.100.1:65536" },
		"endpoint injection": func(c *Config) { c.Server += "\nInsecure=true" },
		"missing TLS name":   func(c *Config) { c.ServerName = "" },
		"IP TLS name":        func(c *Config) { c.ServerName = "192.0.2.1" },
		"TLS line break":     func(c *Config) { c.ServerName = "test\nabc" },
		"duplicate NIC":      func(c *Config) { c.Paths[1].Interface = c.Paths[0].Interface },
		"missing NIC":        func(c *Config) { c.Paths[0].Interface = "typo0" },
		"empty NICs":         func(c *Config) { c.Paths = nil },
		"private key":        func(c *Config) { c.Certificate = "-----BEGIN PRIVATE KEY-----\n" },
		"bad PEM":            func(c *Config) { c.Certificate = "not a CA" },
		"PSK too long":       func(c *Config) { c.AuthKey = strings.Repeat("x", 256) },
	} {
		t.Run(name, func(t *testing.T) {
			v := testConfig()
			mutate(&v)
			if v.validate(nets) == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	pk, sk, _ := ed25519.GenerateKey(rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pk, sk)
	if err != nil {
		t.Fatal(err)
	}
	c.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err := c.validate(nets); err != nil {
		t.Fatal(err)
	}
}

func TestListenHost(t *testing.T) {
	for _, s := range []string{"127.0.0.1:8098", "192.168.3.1:8098", "[::1]:8098", "100.65.1.1:8098"} {
		if _, err := listenHost(s); err != nil {
			t.Fatal(s, err)
		}
	}
	for _, s := range []string{"0.0.0.0:8098", "[::]:8098", "1.1.1.1:8080", "host:8080", "127.0.0.1:65536"} {
		if _, err := listenHost(s); err == nil {
			t.Fatal("accepted", s)
		}
	}
}

func TestValidateListenIsStateless(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state-must-not-be-created")
	for _, args := range [][]string{{"validate-listen", "-state", dir}, {"validate-listen", "-state", dir, "-listen", "192.168.3.1:8098"}} {
		if err := run(args); err != nil {
			t.Fatal(args, err)
		}
	}
	for _, addr := range []string{"0.0.0.0:8098", "[::]:8098", "203.0.113.1:8098", "127.0.0.1:8098\nextra"} {
		if err := run([]string{"validate-listen", "-state", dir, "-listen", addr}); err == nil {
			t.Fatal("accepted", addr)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("validate-listen modified state", err)
	}
}

func TestTelemetry(t *testing.T) {
	name, s, ok := readMetric("[INFO] [STATUS]   path2=eth1.3 srtt=23ms tx=120000 rx=45234 active")
	if !ok || name != "eth1.3" || s.RTT != 23 || s.TX != 120000 || s.RX != 45234 || s.State != "active" {
		t.Fatal(name, s, ok)
	}
	if _, _, ok := readMetric("arbitrary server data"); ok {
		t.Fatal("unexpected telemetry")
	}
}

func TestAuthenticationAndOrigin(t *testing.T) {
	dir := t.TempDir()
	a, err := newAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := newEngine(dir, filepath.Join(dir, "missing"))
	if err != nil {
		t.Fatal(err)
	}
	var files fs.FS = fstest.MapFS{"index.html": {Data: []byte("OK")}}
	h := apiHandler("127.0.0.1", files, e, a)
	call := func(method, path, body, cookie, token, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:8098"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept-Language", "en")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		if token != "" {
			r.Header.Set("X-CSRF-Token", token)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("GET", "/api/config", "", "", "", ""); w.Code != 401 || !strings.Contains(w.Body.String(), "Sign in") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("POST", "/api/setup", `{"username":"admin","password":"testing-password","setupCode":"wrong"}`, "", "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	body := fmt.Sprintf(`{"username":"operator","password":"testing-password","setupCode":%q}`, a.code)
	w := call("POST", "/api/setup", body, "", "", "http://malicious.test")
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	w = call("POST", "/api/setup", body, "", "", "http://127.0.0.1:8098")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 1 {
		t.Fatal("missing session cookie")
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("cookie flags")
	}
	cookie := c.Name + "=" + c.Value
	var view struct {
		CSRF          string `json:"csrf"`
		Authenticated bool   `json:"authenticated"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || !view.Authenticated || view.CSRF == "" {
		t.Fatal(w.Body.String(), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "setup-code")); !os.IsNotExist(err) {
		t.Fatal("setup code not consumed")
	}
	d, _ := os.ReadFile(filepath.Join(dir, "account.json"))
	if strings.Contains(string(d), "testing-password") {
		t.Fatal("plaintext password stored")
	}
	if w := call("POST", "/api/setup", body, "", "", ""); w.Code != 409 {
		t.Fatal("setup reused")
	}
	if w := call("POST", "/api/stop", "{}", cookie, "", ""); w.Code != 403 {
		t.Fatal("missing CSRF accepted")
	}
	if w := call("POST", "/api/stop", "{}", cookie, view.CSRF, "http://elsewhere.test"); w.Code != 403 {
		t.Fatal("cross-origin accepted")
	}
	if w := call("POST", "/api/stop", "{}", cookie, view.CSRF, ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "/api/status", "", cookie, "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"connected":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("POST", "/api/logout", "{}", cookie, view.CSRF, ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "/api/status", "", cookie, "", ""); w.Code != 401 {
		t.Fatal("old session still valid")
	}
	if w := call("POST", "/api/login", `{"username":"operator","password":"testing-password"}`, "", "", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	r := httptest.NewRequest("GET", "http://rebound.example/api/session", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatal("foreign host accepted")
	}
	a2, err := newAuth(dir)
	if err != nil || a2.admin == nil || a2.code != "" {
		t.Fatal("account failed to reload", err)
	}
}
