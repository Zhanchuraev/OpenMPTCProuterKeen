//go:build linux

package main

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const nativeDescription = "OpenMPTCProuterKeen"

var (
	runNativeCommand   = run
	nativeInterface    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._/-]{0,95}$`)
	nativeANSI         = regexp.MustCompile("\x1b" + `\[[0-?]*[ -/]*[@-~]`)
	nativeCommandError = regexp.MustCompile(`(?im)^\s*[A-Za-z0-9_:.-]+\s+error\[[0-9]+\]:`)
)

type nativePolicyConfig struct {
	description string
	denied      map[string]bool
	positive    bool
	unknown     bool
}

type nativeConfig struct {
	policies map[string]*nativePolicyConfig
	globals  map[string]bool
	bound    map[string]bool
}

func ndmNative(command string) (string, error) {
	output, err := runNativeCommand("ndmc", "-c", command)
	output = nativeANSI.ReplaceAllString(output, "")
	if err != nil || nativeCommandError.MatchString(output) {
		// A configuration dump can contain credentials. Never include its contents in an error.
		return "", fmt.Errorf("Keenetic command failed: %s", command)
	}
	return output, nil
}

func parseNativeConfig(raw string) (nativeConfig, error) {
	cfg := nativeConfig{map[string]*nativePolicyConfig{}, map[string]bool{}, map[string]bool{}}
	section, iface := "", ""
	var policy *nativePolicyConfig
	var hasSystem, hasInterface bool
	for _, line := range strings.Split(raw, "\n") {
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			section, iface, policy = "", "", nil
			switch {
			case len(words) == 1 && words[0] == "system":
				hasSystem = true
			case len(words) == 2 && words[0] == "interface":
				section, iface, hasInterface = "interface", words[1], true
			case len(words) == 3 && words[0] == "ip" && words[1] == "policy":
				if cfg.policies[words[2]] != nil {
					return cfg, errors.New("duplicate policy in Keenetic configuration")
				}
				policy = &nativePolicyConfig{denied: map[string]bool{}}
				cfg.policies[words[2]] = policy
			}
		} else if policy != nil {
			switch {
			case len(words) >= 2 && words[0] == "description":
				policy.description = strings.Trim(strings.Join(words[1:], " "), `"`)
			case len(words) == 4 && words[0] == "no" && words[1] == "permit" && words[2] == "global":
				policy.denied[words[3]] = true
				cfg.globals[words[3]] = true
			case words[0] == "permit":
				policy.positive = true
				if len(words) >= 3 && words[1] == "global" {
					cfg.globals[words[2]] = true
				}
			default:
				policy.unknown = true
			}
		} else if section == "interface" && len(words) >= 2 && words[0] == "ip" && words[1] == "global" {
			cfg.globals[iface] = true
		}
		// Outside its definition, a reference can belong to a host, segment or another feature.
		// Keep any referenced policy intact, including new binding types on newer firmware.
		if policy == nil && words[0] != "!" && !strings.HasPrefix(line, "!") {
			for _, token := range words {
				if idPattern.MatchString(token) {
					cfg.bound[token] = true
				}
			}
		}
	}
	if !hasSystem || !hasInterface || !strings.HasSuffix(strings.TrimSpace(raw), "!") {
		return cfg, errors.New("incomplete Keenetic running configuration")
	}
	return cfg, nil
}

func readNativeConfig() (nativeConfig, error) {
	output, err := ndmNative("show running-config")
	if err != nil {
		return nativeConfig{}, err
	}
	return parseNativeConfig(output)
}

func (cfg nativeConfig) owned(id string) (*nativePolicyConfig, error) {
	p := cfg.policies[id]
	if !idPattern.MatchString(id) || p == nil || p.description != nativeDescription {
		return nil, errors.New("native policy identity does not match")
	}
	for other, q := range cfg.policies {
		if other != id && q.description == nativeDescription {
			return nil, errors.New("ambiguous native policy ownership")
		}
	}
	return p, nil
}

func (cfg nativeConfig) denyOnly(id string) error {
	p, err := cfg.owned(id)
	if err != nil {
		return err
	}
	if p.positive || p.unknown {
		return errors.New("native policy contains a permit or a non-managed setting")
	}
	for iface := range cfg.globals {
		if !p.denied[iface] {
			return fmt.Errorf("native policy does not explicitly deny %s", iface)
		}
	}
	return nil
}

func createNative() (string, error) {
	cfg, err := readNativeConfig()
	if err != nil {
		return "", err
	}
	for _, p := range cfg.policies {
		if p.description == nativeDescription {
			return "", errors.New("a native policy with the project name already exists")
		}
	}
	id := ""
	for i := 0; i < 100; i++ {
		candidate := fmt.Sprintf("Policy%d", i)
		if cfg.policies[candidate] == nil && !cfg.bound[candidate] {
			id = candidate
			break
		}
	}
	if id == "" {
		return "", errors.New("no available native policy ID")
	}
	interfaces := make([]string, 0, len(cfg.globals))
	for iface := range cfg.globals {
		if !nativeInterface.MatchString(iface) {
			return "", errors.New("unrecognized native uplink identifier")
		}
		interfaces = append(interfaces, iface)
	}
	if len(interfaces) == 0 {
		return "", errors.New("no native uplinks found in configuration")
	}
	sort.Strings(interfaces)
	// Entering an existing policy is also successful. Require NDM's explicit
	// creation acknowledgment before touching the object, even after our name scan.
	reply, err := ndmNative("ip policy " + id)
	if err != nil {
		return "", err
	}
	if !confirmedNativeCreation(reply, id) {
		return "", fmt.Errorf("Keenetic did not confirm creation of %s", id)
	}
	if _, err = ndmNative("ip policy " + id + " description " + nativeDescription); err != nil {
		// A timeout may leave either an empty object or the labelled one.
		if cleanup := rollbackNativeCreation(id); cleanup != nil {
			return id, errors.Join(err, cleanup)
		}
		return "", err
	} else {
		for _, iface := range interfaces {
			if _, err = ndmNative("ip policy " + id + " no permit global " + iface); err != nil {
				break
			}
		}
	}
	if err == nil {
		cfg, err = readNativeConfig()
		if err == nil {
			err = cfg.denyOnly(id)
		}
	}
	if err == nil {
		_, err = ndmNative("system configuration save")
	}
	if err == nil {
		return id, nil
	}
	if cleanup := removeNative(id, true); cleanup != nil {
		return id, fmt.Errorf("native policy setup failed: %w (rollback: %v)", err, cleanup)
	}
	return "", err
}

func confirmedNativeCreation(reply, id string) bool {
	message := fmt.Sprintf("Network::PolicyTable: created policy %q.", id)
	for _, line := range strings.Split(reply, "\n") {
		if strings.EqualFold(strings.TrimSpace(line), message) {
			return true
		}
	}
	return false
}

func rollbackNativeCreation(id string) error {
	cfg, err := readNativeConfig()
	if err != nil {
		return err
	}
	if cfg.bound[id] {
		return errAssigned
	}
	p := cfg.policies[id]
	if p == nil {
		return nil
	}
	if p.description == nativeDescription {
		if _, err := cfg.owned(id); err != nil {
			return err
		}
	} else if (p.description != "" && p.description != id) || p.positive || p.unknown {
		return fmt.Errorf("new native policy %s changed during creation; retained", id)
	}
	return eraseNative(id)
}

func parseNativeStatus(id, raw string) (string, int, error) {
	validHeader := false
	var mark uint64
	var table int
	header := "policy, name = " + id + ", description = " + nativeDescription + ":"
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "policy,") {
			if l != header || validHeader {
				return "", 0, errors.New("unexpected native policy status")
			}
			validHeader = true
			continue
		}
		key, value, ok := strings.Cut(l, ":")
		if !ok || !validHeader {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "mark":
			n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(value), "0x"), 16, 32)
			if err != nil || mark != 0 || n == 0 {
				return "", 0, errors.New("invalid native fwmark")
			}
			mark = n
		case "table4":
			n, err := strconv.ParseUint(value, 10, 31)
			if err != nil || table != 0 || n == 0 || n == 253 || n == 254 || n == 255 {
				return "", 0, errors.New("invalid native IPv4 routing table")
			}
			table = int(n)
		}
	}
	if !validHeader || mark == 0 || table == 0 {
		return "", 0, errors.New("Keenetic has not allocated the native mark and routing table")
	}
	return fmt.Sprintf("0x%x", mark), table, nil
}

func inspectNative(id string) (string, int, error) {
	cfg, err := readNativeConfig()
	if err != nil {
		return "", 0, err
	}
	if err = cfg.denyOnly(id); err != nil {
		return "", 0, err
	}
	raw, err := ndmNative("show ip policy " + id)
	if err != nil {
		return "", 0, err
	}
	return parseNativeStatus(id, raw)
}

func checkUnassigned(id string) error {
	cfg, err := readNativeConfig()
	if err != nil {
		return err
	}
	if cfg.bound[id] {
		return errAssigned
	}
	if idPattern.MatchString(id) && cfg.policies[id] == nil {
		return nil
	}
	_, err = cfg.owned(id)
	return err
}

func removeNative(id string, rollback bool) error {
	cfg, err := readNativeConfig()
	if err != nil {
		return err
	}
	// Removal can have succeeded just before a save failed or the process exited.
	// A receipt and an unused, absent ID allow retrying that save without deleting anything.
	if !rollback && idPattern.MatchString(id) && cfg.policies[id] == nil && !cfg.bound[id] {
		_, err = ndmNative("system configuration save")
		return err
	}
	p, err := cfg.owned(id)
	if err != nil {
		return err
	}
	if cfg.bound[id] {
		return errAssigned
	}
	if p.unknown || (!rollback && p.positive) {
		return errors.New("native policy has settings outside project ownership")
	}
	return eraseNative(id)
}

func eraseNative(id string) error {
	if _, err := ndmNative("no ip policy " + id); err != nil {
		return err
	}
	cfg, err := readNativeConfig()
	if err != nil {
		return err
	}
	if cfg.policies[id] != nil || cfg.bound[id] {
		return errors.New("Keenetic did not remove the native policy")
	}
	_, err = ndmNative("system configuration save")
	return err
}

func deleteNative(id string) error { return removeNative(id, false) }
