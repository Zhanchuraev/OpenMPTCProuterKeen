package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type PathStats struct {
	RTT      uint64 `json:"rttMs"`
	TX       uint64 `json:"txBytes"`
	RX       uint64 `json:"rxBytes"`
	State    string `json:"state"`
	measured time.Time
}
type Traffic struct {
	RX uint64 `json:"rxBytes"`
	TX uint64 `json:"txBytes"`
}
type Status struct {
	Running         bool                 `json:"running"`
	Connected       bool                 `json:"connected"`
	EngineAvailable bool                 `json:"engineAvailable"`
	State           string               `json:"state"`
	StartedAt       *time.Time           `json:"startedAt,omitempty"`
	LastError       string               `json:"lastError,omitempty"`
	Interfaces      []NetworkInterface   `json:"interfaces"`
	Stats           *Traffic             `json:"stats,omitempty"`
	PathStats       map[string]PathStats `json:"pathStats,omitempty"`
}

type Engine struct {
	mu          sync.Mutex
	dir, binary string
	cfg         Config
	cmd         *exec.Cmd
	done        chan struct{}
	started     time.Time
	lastError   string
	stopping    bool
	metrics     map[string]PathStats
}

func newEngine(dir, binary string) (*Engine, error) {
	e := &Engine{dir: dir, binary: binary, cfg: Config{Profile: Profile{Scheduler: "wlb", Paths: []Path{}}}}
	err := readJSON(filepath.Join(dir, "profile.json"), &e.cfg)
	if err != nil && !absent(err) {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	return e, nil
}
func (e *Engine) publicConfig() PublicConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.public()
}
func (e *Engine) save(in ConfigInput) (PublicConfig, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cmd != nil {
		return PublicConfig{}, errors.New("Остановите туннель перед изменением настроек.")
	}
	cfg := e.cfg
	cfg.Profile = in.Profile
	if in.Certificate != nil {
		cfg.Certificate = strings.TrimSpace(*in.Certificate)
	}
	if in.AuthKey != "" {
		cfg.AuthKey = in.AuthKey
	}
	nets, err := interfaces()
	if err != nil {
		return PublicConfig{}, err
	}
	if err := cfg.validate(nets); err != nil {
		return PublicConfig{}, err
	}
	if err := saveJSON(filepath.Join(e.dir, "profile.json"), cfg); err != nil {
		return PublicConfig{}, err
	}
	e.cfg = cfg
	e.lastError = ""
	return cfg.public(), nil
}

func (e *Engine) start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cmd != nil {
		if e.stopping {
			return errors.New("Дождитесь остановки туннеля.")
		}
		return nil
	}
	if err := e.cfg.validate(nil); err != nil {
		return err
	}
	if _, err := net.InterfaceByName(tunName); err == nil {
		return fmt.Errorf("Интерфейс %s уже занят.", tunName)
	}
	if !executable(e.binary) {
		return errors.New("Исполняемый файл MQVPN недоступен.")
	}
	profile := filepath.Join(e.dir, "runtime.json")
	if err := saveJSON(profile, engineConfig(e.cfg)); err != nil {
		return err
	}
	ca := filepath.Join(e.dir, "trust.pem")
	started := false
	defer func() {
		if !started {
			_ = os.Remove(profile)
			_ = os.Remove(ca)
		}
	}()
	if e.cfg.Certificate != "" {
		if err := writePrivate(ca, []byte(e.cfg.Certificate+"\n")); err != nil {
			return err
		}
	} else {
		ca = "/opt/etc/ssl/certs/ca-certificates.crt"
		if s, err := os.Stat(ca); err != nil || !s.Mode().IsRegular() {
			return errors.New("Не найден набор CA Entware. Установите ca-bundle или задайте CA в панели.")
		}
	}
	// No shell or untrusted executable paths; the PSK never appears in argv.
	cmd := exec.Command(e.binary, "--config", profile)
	cmd.Dir = e.dir
	cmd.Env = []string{"PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "SSL_CERT_FILE=" + ca}
	configureChild(cmd)
	rd, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stderr = wr
	cmd.Stdout = wr
	if err = cmd.Start(); err != nil {
		_ = rd.Close()
		_ = wr.Close()
		return err
	}
	_ = wr.Close()
	e.cmd = cmd
	e.started = time.Now().UTC()
	e.lastError = ""
	e.stopping = false
	e.metrics = make(map[string]PathStats)
	e.done = make(chan struct{})
	started = true
	go e.watch(cmd, rd, profile)
	return nil
}

var metricLine = regexp.MustCompile(`\[STATUS\]\s+path[0-9]+=([A-Za-z0-9_.-]+) srtt=([0-9]+)ms tx=([0-9]+) rx=([0-9]+) ([A-Za-z0-9_-]+)`)

func readMetric(line string) (string, PathStats, bool) {
	m := metricLine.FindStringSubmatch(line)
	if m == nil {
		return "", PathStats{}, false
	}
	nums := [3]uint64{}
	for i := range nums {
		n, err := strconv.ParseUint(m[i+2], 10, 64)
		if err != nil {
			return "", PathStats{}, false
		}
		nums[i] = n
	}
	return m[1], PathStats{nums[0], nums[1], nums[2], m[5], time.Now()}, true
}

func (e *Engine) watch(cmd *exec.Cmd, rd *os.File, profile string) {
	// Only export known numeric telemetry and fixed diagnostics. Raw logs may
	// include deployment information and are never written to flash.
	sc := bufio.NewScanner(rd)
	for sc.Scan() {
		line := sc.Text()
		if name, stats, ok := readMetric(line); ok {
			e.mu.Lock()
			e.metrics[name] = stats
			e.mu.Unlock()
		} else {
			reason := ""
			lower := strings.ToLower(line)
			switch {
			case strings.Contains(lower, "certificate") && (strings.Contains(lower, "fail") || strings.Contains(lower, "reject")):
				reason = "Ошибка проверки TLS-сертификата сервера."
			case strings.Contains(lower, "auth") && (strings.Contains(lower, "fail") || strings.Contains(lower, "reject")):
				reason = "Сервер отклонил аутентификацию MQVPN."
			case strings.Contains(lower, "tun") && strings.Contains(lower, "fail"):
				reason = "MQVPN не смог настроить интерфейс TUN."
			case strings.Contains(lower, "failed to create udp socket"):
				reason = "Не удалось привязать UDP-сокет к выбранному интерфейсу."
			}
			if reason != "" {
				e.mu.Lock()
				e.lastError = reason
				e.mu.Unlock()
			}
		}
	}
	// Keep draining even if a future engine version writes an oversized line.
	if sc.Err() != nil {
		_, _ = io.Copy(io.Discard, rd)
	}
	_ = rd.Close()
	err := cmd.Wait()
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = os.Remove(profile)
	_ = os.Remove(filepath.Join(e.dir, "trust.pem"))
	if e.stopping {
		e.lastError = ""
	} else if err != nil && e.lastError == "" {
		e.lastError = fmt.Sprintf("Процесс MQVPN завершился (%v).", err)
	}
	e.cmd = nil
	e.stopping = false
	close(e.done)
}

func (e *Engine) stop() error {
	e.mu.Lock()
	if e.cmd == nil {
		e.mu.Unlock()
		return nil
	}
	cmd, done := e.cmd, e.done
	e.stopping = true
	err := cmd.Process.Signal(syscall.SIGTERM)
	e.mu.Unlock()
	if err != nil && !errors.Is(err, os.ErrProcessDone) {
		_ = cmd.Process.Kill()
	}
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return err
		}
	}
	select {
	case <-done:
		return nil
	case <-time.After(3 * time.Second):
		return errors.New("MQVPN ещё завершает работу.")
	}
}
func executable(path string) bool {
	s, err := os.Stat(path)
	return err == nil && s.Mode().IsRegular() && s.Mode()&0111 != 0
}
func traffic() *Traffic {
	var t Traffic
	for file, target := range map[string]*uint64{"rx_bytes": &t.RX, "tx_bytes": &t.TX} {
		v, err := os.ReadFile(filepath.Join("/sys/class/net", tunName, "statistics", file))
		if err != nil {
			return nil
		}
		*target, err = strconv.ParseUint(strings.TrimSpace(string(v)), 10, 64)
		if err != nil {
			return nil
		}
	}
	return &t
}
func (e *Engine) status() (Status, error) {
	nets, err := interfaces()
	if err != nil {
		return Status{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := Status{Interfaces: nets, EngineAvailable: executable(e.binary), State: "stopped", LastError: e.lastError, Running: e.cmd != nil}
	if !s.Running {
		if e.lastError != "" {
			s.State = "error"
		}
		return s, nil
	}
	start := e.started
	s.StartedAt = &start
	if e.stopping {
		s.State = "stopping"
		return s, nil
	}
	s.State = "connecting"
	if tun, err := net.InterfaceByName(tunName); err == nil && tun.Flags&net.FlagUp != 0 {
		addrs, _ := tun.Addrs()
		for _, addr := range addrs {
			ip, _, _ := net.ParseCIDR(addr.String())
			if ip.To4() != nil {
				s.Connected = true
				break
			}
		}
	}
	if s.Connected {
		s.State = "connected"
		s.LastError = ""
		s.Stats = traffic()
		s.PathStats = make(map[string]PathStats)
		for name, v := range e.metrics {
			if time.Since(v.measured) < 45*time.Second {
				s.PathStats[name] = v
			}
		}
	}
	return s, nil
}
