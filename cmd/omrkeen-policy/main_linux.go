//go:build linux

// Command omrkeen-policy connects an opt-in Keenetic client policy to the tunnel.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const stateDir = "/opt/etc/omrkeen"
const runDir = "/opt/var/run/omrkeen"
const ownerFile = stateDir + "/policy.owner"
const pidFile = runDir + "/policy-watch.pid"
const errorFile = runDir + "/policy-error"
const hookFile = "/opt/etc/ndm/netfilter.d/zzzz-openmptcprouterkeen.sh"
const hookTarget = "/opt/lib/omrkeen/current/policy.sh"

var idPattern = regexp.MustCompile("^Policy([0-9]|[1-9][0-9])$")
var markPattern = regexp.MustCompile("^0x[0-9a-f]{1,8}$")
var errAssigned = errors.New("selected policy still has device or segment assignments")

type receipt struct {
	ID    string
	Mark  string
	Table int
}

func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	s := strings.TrimSpace(string(output))
	if err != nil {
		brief := s
		if name == "ndmc" {
			brief = ""
		}
		if len(brief) > 400 {
			brief = brief[:400]
		}
		return s, fmt.Errorf("%s: %w: %s", name, err, brief)
	}
	return s, nil
}

func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	return err
}

func loadReceipt() (receipt, error) {
	var r receipt
	raw, e := os.ReadFile(ownerFile)
	if e != nil {
		return r, e
	}
	if json.Unmarshal(raw, &r) != nil || !idPattern.MatchString(r.ID) || (r.Mark != "" && (!markPattern.MatchString(r.Mark) || r.Table <= 0)) {
		return r, errors.New("invalid policy ownership record")
	}
	return r, nil
}

func saveReceipt(r receipt) error {
	data, e := json.Marshal(r)
	if e != nil {
		return e
	}
	return atomicWrite(ownerFile, append(data, '\n'))
}

func reconcile(r receipt) error {
	mark, table, e := inspectNative(r.ID)
	if e != nil {
		return e
	}
	if !markPattern.MatchString(mark) || table <= 0 {
		return errors.New("invalid native routing identity")
	}
	if r.Mark != "" && (r.Mark != mark || r.Table != table) {
		// Remove only this installation's exact rules before a new mark can be used.
		if e = clearKernel(r.Mark, r.Table); e != nil {
			return e
		}
	}
	if r.Mark != mark || r.Table != table {
		r.Mark, r.Table = mark, table
		if e = saveReceipt(r); e != nil {
			return e
		}
	}
	return reconcileKernel(mark, table)
}

func lock(name string, nonblock bool) (*os.File, error) {
	f, e := os.OpenFile(filepath.Join(runDir, name), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	flags := syscall.LOCK_EX
	if nonblock {
		flags |= syscall.LOCK_NB
	}
	if e = syscall.Flock(int(f.Fd()), flags); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func syncLocked() error {
	f, e := lock("policy-change.lock", false)
	if e != nil {
		return e
	}
	defer f.Close()
	r, e := loadReceipt()
	if e != nil {
		return e
	}
	return reconcile(r)
}

func watcherPID() int {
	b, e := os.ReadFile(pidFile)
	if e != nil {
		return 0
	}
	pid, e := strconv.Atoi(strings.TrimSpace(string(b)))
	if e != nil || pid <= 1 {
		return 0
	}
	path := "/proc/" + strconv.Itoa(pid)
	args, e := os.ReadFile(path + "/cmdline")
	if e != nil {
		return 0
	}
	fields := strings.Split(strings.TrimRight(string(args), "\x00"), "\x00")
	if len(fields) != 2 || fields[1] != "watch" {
		return 0
	}
	exe, e := os.Readlink(path + "/exe")
	if e != nil || filepath.Base(strings.TrimSuffix(exe, " (deleted)")) != "omrkeen-policy" {
		return 0
	}
	return pid
}

func startWatch() error {
	if _, e := loadReceipt(); e != nil {
		return e
	}
	l, e := lock("policy-launch.lock", false)
	if e != nil {
		return e
	}
	defer l.Close()
	if watcherPID() > 0 {
		return nil
	}
	self, e := os.Executable()
	if e != nil {
		return e
	}
	p := exec.Command(self, "watch")
	p.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if e = p.Start(); e != nil {
		return e
	}
	_ = p.Process.Release()
	for range 40 {
		if watcherPID() > 0 {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("policy watcher failed to start")
}

// NDM runs netfilter hooks during rule rebuilds. Wake the watcher asynchronously
// so its read of NDM state cannot deadlock the callback.
func ensureHook() error {
	target, e := os.Readlink(hookFile)
	if e == nil && target == hookTarget {
		return nil
	}
	if errors.Is(e, os.ErrNotExist) {
		if _, e = os.Stat(filepath.Dir(hookFile)); errors.Is(e, os.ErrNotExist) {
			return nil
		}
		return os.Symlink(hookTarget, hookFile)
	}
	return errors.New("netfilter hook path occupied")
}
func removeHook() error {
	target, e := os.Readlink(hookFile)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil || target != hookTarget {
		return errors.New("netfilter hook ownership changed")
	}
	return os.Remove(hookFile)
}

func stopWatch() error {
	l, e := lock("policy-launch.lock", false)
	if e != nil {
		return e
	}
	defer l.Close()
	pid := watcherPID()
	if pid == 0 {
		return nil
	}
	if e = syscall.Kill(pid, syscall.SIGTERM); e != nil && !errors.Is(e, syscall.ESRCH) {
		return e
	}
	for range 250 {
		if watcherPID() != pid {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("policy watcher still running")
}

func watch() error {
	f, e := lock("policy-watch.lock", true)
	if errors.Is(e, syscall.EWOULDBLOCK) {
		return nil
	}
	if e != nil {
		return e
	}
	defer f.Close()
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(term)
	wake := make(chan os.Signal, 1)
	signal.Notify(wake, syscall.SIGUSR1)
	defer signal.Stop(wake)
	if e = atomicWrite(pidFile, []byte(strconv.Itoa(os.Getpid())+"\n")); e != nil {
		return e
	}
	defer os.Remove(pidFile)
	last := "?"
	for {
		e = syncLocked()
		if errors.Is(e, os.ErrNotExist) {
			return nil
		}
		msg := ""
		if e != nil {
			msg = e.Error()
		}
		if last != msg {
			if msg == "" {
				_ = os.Remove(errorFile)
			} else {
				_ = atomicWrite(errorFile, []byte(msg+"\n"))
			}
			last = msg
		}
		select {
		case <-term:
			return nil
		case <-wake:
			// Coalesce bursts while Keenetic/XKeen rebuild their chains.
			time.Sleep(250 * time.Millisecond)
		case <-time.After(8 * time.Second):
		}
	}
}

func enable() error {
	f, e := lock("policy-change.lock", false)
	if e != nil {
		return e
	}
	defer f.Close()
	r, e := loadReceipt()
	if errors.Is(e, os.ErrNotExist) {
		id, e := createNative()
		if e != nil {
			// A native change may have completed even if saving/rollback failed.
			// Retain the identity only if an independent reread proves ownership.
			if idPattern.MatchString(id) {
				cfg, readErr := readNativeConfig()
				if readErr == nil {
					if _, ownedErr := cfg.owned(id); ownedErr == nil {
						return errors.Join(e, saveReceipt(receipt{ID: id}))
					}
				}
			}
			return e
		}
		if !idPattern.MatchString(id) {
			return errors.New("unexpected new policy ID")
		}
		r = receipt{ID: id}
		if e = saveReceipt(r); e != nil {
			return errors.Join(e, deleteNative(id))
		}
	} else if e != nil {
		return e
	}
	if e = reconcile(r); e != nil {
		return e
	}
	if e = ensureHook(); e != nil {
		return e
	}
	fmt.Println("OpenMPTCProuterKeen", r.ID)
	return startWatch()
}

func disable() error {
	// Check bindings before touching the daemon or the live kernel configuration.
	f, e := lock("policy-change.lock", false)
	if e != nil {
		return e
	}
	r, e := loadReceipt()
	if errors.Is(e, os.ErrNotExist) {
		f.Close()
		return nil
	}
	if e == nil {
		e = checkUnassigned(r.ID)
	}
	f.Close()
	if e != nil {
		return e
	}
	if e = stopWatch(); e != nil {
		return e
	}
	f, e = lock("policy-change.lock", false)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = checkUnassigned(r.ID); e != nil {
		_ = startWatch()
		return e
	}
	if r.Mark != "" {
		if e = clearKernel(r.Mark, r.Table); e != nil {
			_ = startWatch()
			return e
		}
	}
	if e = removeHook(); e != nil {
		_ = startWatch()
		return e
	}
	if e = deleteNative(r.ID); e != nil {
		_ = ensureHook()
		_ = startWatch()
		return e
	}
	_ = os.Remove(errorFile)
	return os.Remove(ownerFile)
}

func status() error {
	r, e := loadReceipt()
	if errors.Is(e, os.ErrNotExist) {
		fmt.Println("disabled")
		return nil
	}
	if e != nil {
		return e
	}
	mark, t, e := inspectNative(r.ID)
	if e != nil {
		return e
	}
	fmt.Printf("OpenMPTCProuterKeen %s mark=%s table=%d watcher=%d\n", r.ID, mark, t, watcherPID())
	if b, e := os.ReadFile(errorFile); e == nil {
		return errors.New(strings.TrimSpace(string(b)))
	}
	return nil
}

func action(s string) error {
	if s == "enable" || s == "disable" {
		f, e := lock("policy-operation.lock", false)
		if e != nil {
			return e
		}
		defer f.Close()
		if s == "enable" {
			if _, e := os.Lstat("/opt/var/run/.omrkeen-install-lock"); e == nil {
				return errors.New("installation or removal is in progress")
			} else if !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
	}
	switch s {
	case "enable":
		return enable()
	case "sync":
		return syncLocked()
	case "start":
		return startWatch()
	case "stop":
		return stopWatch()
	case "watch":
		return watch()
	case "wake":
		if pid := watcherPID(); pid > 0 {
			return syscall.Kill(pid, syscall.SIGUSR1)
		}
		return nil
	case "disable":
		return disable()
	case "status":
		return status()
	}
	return errors.New("usage: omrkeen-policy enable|disable|status|sync|start|stop")
}

func main() {
	if len(os.Args) != 2 || os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "usage (root): omrkeen-policy enable|disable|status|sync|start|stop")
		os.Exit(2)
	}
	os.Setenv("PATH", "/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	syscall.Umask(0077)
	if e := os.MkdirAll(runDir, 0700); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e := action(os.Args[1]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		if errors.Is(e, errAssigned) {
			os.Exit(3)
		}
		os.Exit(1)
	}
}
