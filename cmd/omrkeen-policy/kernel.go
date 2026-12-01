//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const tunnelTable = "28762"
const tunnelName = "omrkeen0"

// Use a dedicated routing table. The native policy can change its table at any
// time and owns all entries there. The terminal rule survives loss of the TUN.
type policyRule struct {
	pref int
	to   string
	act  string
}

func routeRules(family string) []policyRule {
	rules := []policyRule{{65, "", "prohibit"}}
	overlayPrefix := "fd7a:115c:a1e0::/48"
	networks := []string{"fc00::/7", "fe80::/10"}
	if family == "-4" {
		overlayPrefix = "100.64.0.0/10"
		networks = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"}
	}
	rules = append(rules, policyRule{63, overlayPrefix, "lookup 52 suppress_prefixlength 0"})
	for _, prefix := range networks {
		rules = append(rules, policyRule{63, prefix, "lookup main suppress_prefixlength 0"})
	}
	if family == "-4" {
		rules = append(rules, policyRule{64, "", "lookup " + tunnelTable})
	}
	return rules
}

func (r policyRule) spec(mark string) []string {
	args := []string{"from", "all"}
	if r.to != "" {
		args = append(args, "to", r.to)
	}
	args = append(args, "fwmark", mark)
	return append(args, strings.Fields(r.act)...)
}

func (r policyRule) display(mark string) string {
	return fmt.Sprintf("%d: %s", r.pref, strings.Join(r.spec(mark), " "))
}

func syncRules(family, mark string, remove bool) error {
	list, err := run("ip", family, "rule", "show")
	if err != nil {
		return err
	}
	wanted := routeRules(family)
	owned := map[string]bool{}
	for _, r := range wanted {
		owned[r.display(mark)] = true
	}
	count := map[string]int{}
	tailscaleLookup := false
	for _, line := range strings.Split(list, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		entry := strings.Join(f, " ")
		if len(f) == 5 && strings.Join(f[1:], " ") == "from all lookup 52" {
			tailscaleLookup = true
		}
		count[entry]++
		if remove || owned[entry] {
			continue
		}
		if f[0] == "63:" || f[0] == "64:" || f[0] == "65:" || strings.Contains(" "+entry+" ", " lookup "+tunnelTable+" ") {
			return fmt.Errorf("routing rule conflicts with device policy (%s, preference %s)", family, f[0])
		}
	}
	for _, r := range wanted {
		n := count[r.display(mark)]
		op := "add"
		// Consult Tailscale's table only while its catch-all rule exists
		// and only for the overlay ranges. Never use an exit node's default.
		if remove || strings.HasPrefix(r.act, "lookup 52 ") && !tailscaleLookup {
			op = "del"
		} else if n == 0 {
			n = 1
		} else {
			continue
		}
		for ; n > 0; n-- {
			args := []string{family, "rule", op, "pref", strconv.Itoa(r.pref)}
			if _, err := run("ip", append(args, r.spec(mark)...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

func tunnelReady() bool {
	iface, err := net.InterfaceByName(tunnelName)
	if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagPointToPoint == 0 {
		return false
	}
	flags, err := os.ReadFile("/sys/class/net/" + tunnelName + "/tun_flags")
	value, parseErr := strconv.ParseUint(strings.TrimSpace(string(flags)), 0, 32)
	if err != nil || parseErr != nil || value&1 == 0 {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ip, _, e := net.ParseCIDR(addr.String()); e == nil && ip.To4() != nil && ip.IsGlobalUnicast() {
			return true
		}
	}
	return false
}

const ownedRoute = "default dev " + tunnelName + " proto static scope link metric " + tunnelTable

func currentTunnelRoute(remove bool) (bool, error) {
	list, err := run("ip", "-4", "route", "show", "table", tunnelTable)
	if err != nil && !strings.Contains(list, "FIB table does not exist") {
		return false, err
	}
	exists := false
	if err == nil {
		for _, line := range strings.Split(list, "\n") {
			line = strings.Join(strings.Fields(line), " ")
			switch strings.TrimSuffix(line, " linkdown") {
			case "":
			case ownedRoute:
				exists = true
			default:
				if !remove {
					return false, fmt.Errorf("routing table %s already contains a foreign route", tunnelTable)
				}
			}
		}
	}
	return exists, nil
}

func syncTunnelRoute(remove bool) error {
	exists, err := currentTunnelRoute(remove)
	if err != nil {
		return err
	}
	need := !remove && tunnelReady()
	if need == exists {
		return nil
	}
	op := "del"
	if need {
		op = "add"
	}
	args := append([]string{"-4", "route", op, "table", tunnelTable}, strings.Fields(ownedRoute)...)
	_, err = run("ip", args...)
	return err
}

// Insert a policy-specific exception before XKeen's redirects, after Keenetic
// classifies the LAN device. NDM's port forwards, DNS and other clients' marks
// keep their normal processing. Commit each table's changes in one transaction.
type filterRule struct {
	chain, comment string
	args           string
	position       string
}

func filterRules(family, table, mark string) []filterRule {
	tag := "omrkeen-policy-" + mark
	switch table {
	case "mangle", "nat":
		rules := []filterRule{{"PREROUTING", tag + "-pre", "-m mark --mark " + mark + " -m conntrack --ctdir ORIGINAL", "before-proxy"}}
		if family == "-4" && table == "mangle" {
			// A public server can send replies with a DSCP value used by
			// another proxy. Only replies to our own SNATed flows bypass it.
			rules = append(rules, filterRule{"PREROUTING", tag + "-reply", "-i " + tunnelName + " -m connmark --mark " + mark + " -m conntrack --ctdir REPLY", "before-proxy"})
		}
		if table == "nat" && family == "-4" {
			rules = append(rules, filterRule{"POSTROUTING", tag + "-snat", "-o " + tunnelName + " -m connmark --mark " + mark + " -m conntrack --ctdir ORIGINAL", "first"})
		}
		return rules
	case "filter":
		if family == "-4" {
			return []filterRule{
				{"FORWARD", tag + "-out", "-o " + tunnelName + " -m mark --mark " + mark + " -m connmark --mark " + mark + " -m conntrack --ctstate NEW,ESTABLISHED,RELATED --ctdir ORIGINAL", "before-forward"},
				{"FORWARD", tag + "-in", "-i " + tunnelName + " -m connmark --mark " + mark + " -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY", "before-forward"},
			}
		}
	}
	return nil
}

func (r filterRule) spec() string {
	target := "ACCEPT"
	if strings.HasSuffix(r.comment, "-snat") {
		target = "MASQUERADE"
	}
	return r.args + " -m comment --comment " + r.comment + " -j " + target
}

func ruleAnchor(rows []string, placement string) int {
	if placement == "first" {
		return 0
	}
	for i, row := range rows {
		lower := " " + strings.ToLower(row)
		if placement == "before-forward" && strings.HasSuffix(" "+row, " -j _NDM_FORWARD") {
			return i
		}
		if placement == "before-proxy" && (strings.Contains(lower, " -j xkeen") || strings.Contains(lower, " -j tproxy") || strings.Contains(lower, " -j redirect") && strings.Contains(lower, "xkeen")) {
			return i
		}
	}
	return len(rows)
}

func hasComment(row, comment string) bool {
	fields := strings.Fields(row)
	for i, f := range fields {
		if f == "--comment" && i+1 < len(fields) && strings.Trim(fields[i+1], "\"") == comment {
			return true
		}
	}
	return false
}

func restoreTable(binary, table string, changes []string) error {
	if len(changes) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary+"-restore", "--noflush")
	cmd.Stdin = strings.NewReader("*" + table + "\n" + strings.Join(changes, "\n") + "\nCOMMIT\n")
	out, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("%s-restore %s: %w: %.300s", binary, table, e, out)
	}
	return nil
}

// XKeen can RETURN for its deny-MAC set before NDM has classified the packet.
// Only those MACs need the early lookup. Mirror NDM's MARK/CONNMARK pair for
// our bindings, preserving precedence of individual and segment bindings.
func earlyClassification(chains map[string][]string, mark string, remove bool) ([]string, error) {
	chain := "OMRK_C_" + strings.TrimPrefix(mark, "0x")
	tag := "omrkeen-policy-" + mark + "-class"
	rows, exists := chains[chain]
	for _, row := range rows {
		if !hasComment(row, tag) {
			return nil, fmt.Errorf("foreign rule in chain %s", chain)
		}
	}
	if exists && len(rows) == 0 {
		return nil, fmt.Errorf("empty chain %s already exists", chain)
	}
	pre := chains["PREROUTING"]
	cut, native := -1, ""
	for i, row := range pre {
		if strings.HasSuffix(" "+row, " -j _NDM_HOTSPOT_PREROUTING_MANGL") || strings.HasSuffix(" "+row, " -j _NDM_HOTSPOT_PRERT") {
			fields := strings.Fields(row)
			native = fields[len(fields)-1]
			break
		}
		if cut < 0 && strings.Contains(row, "--match-set xkeen_deny_mac src") && strings.HasSuffix(row, " -j RETURN") {
			cut = i
		}
	}
	var desired []string
	if !remove && cut >= 0 && native != "" {
		desired = projectedClassifiers(chains[native], mark, tag)
	}
	var changes []string
	prefix := "-m set --match-set xkeen_deny_mac src -m conntrack --ctdir ORIGINAL -m comment --comment " + tag + " -j " + chain
	bound := false
	for i := len(pre) - 1; i >= 0; i-- {
		if !hasComment(pre[i], tag) {
			continue
		}
		if len(desired) > 0 && !bound && i < cut {
			bound = true
			continue
		}
		changes = append(changes, "-D PREROUTING "+pre[i])
		pre = slices.Delete(pre, i, i+1)
		if i < cut {
			cut--
		}
	}
	if len(desired) > 0 && !exists {
		changes = append(changes, "-N "+chain)
	}
	canonical := func(s string) string { return strings.ReplaceAll(s, "\""+tag+"\"", tag) }
	if !slices.EqualFunc(rows, desired, func(a, b string) bool { return canonical(a) == b }) {
		for _, row := range rows {
			changes = append(changes, "-D "+chain+" "+row)
		}
		for _, row := range desired {
			changes = append(changes, "-A "+chain+" "+row)
		}
	}
	if len(desired) == 0 && exists {
		changes = append(changes, "-X "+chain)
	} else if len(desired) > 0 && !bound {
		changes = append(changes, fmt.Sprintf("-I PREROUTING %d %s", cut+1, prefix))
		pre = slices.Insert(pre, cut, prefix)
	}
	chains["PREROUTING"] = pre
	return changes, nil
}

func projectedClassifiers(rows []string, mark, comment string) []string {
	targets := map[string]bool{}
	for _, row := range rows {
		selector, action, ok := strings.Cut(row, " -j ")
		if ok && (action == "MARK --set-xmark "+mark+"/0xffffffff" || action == "MARK --set-mark "+mark) {
			targets[selector] = true
		}
	}
	var desired []string
	tag := " -m comment --comment " + comment + " -j "
	for _, row := range rows {
		selector, action, ok := strings.Cut(row, " -j ")
		if !ok || action != "RETURN" || len(targets) == 0 {
			continue
		}
		if targets[selector] {
			// The vendor classifier name exceeds the target-name limit of
			// some Entware iptables builds. Use its two standard actions.
			desired = append(desired, selector+tag+"MARK --set-xmark "+mark+"/0xffffffff",
				selector+tag+"CONNMARK --save-mark --nfmask 0xffffffff --ctmask 0xffffffff")
			delete(targets, selector)
		} else {
			overlaps := false
			for target := range targets {
				// Two different source MACs can never match one packet.
				if strings.HasPrefix(selector, "-m mac --mac-source ") && strings.HasPrefix(target, "-m mac --mac-source ") {
					continue
				}
				overlaps = true
				break
			}
			if !overlaps {
				continue
			}
		}
		desired = append(desired, selector+tag+"RETURN")
	}
	return desired
}

func syncFirewall(family, table, mark string, remove bool) error {
	binary := "iptables"
	if family == "-6" {
		binary = "ip6tables"
	}
	wanted := filterRules(family, table, mark)
	if len(wanted) == 0 {
		return nil
	}
	dump, err := run(binary, "-t", table, "-S")
	if err != nil {
		if family == "-6" && table == "nat" && strings.Contains(dump, "Table does not exist") {
			return nil
		}
		return err
	}
	chains := map[string][]string{}
	for _, line := range strings.Split(dump, "\n") {
		parts := strings.SplitN(line, " ", 3)
		if len(parts) == 3 && parts[0] == "-A" {
			chains[parts[1]] = append(chains[parts[1]], parts[2])
		} else if len(parts) == 2 && parts[0] == "-N" {
			chains[parts[1]] = nil
		}
	}
	var changes []string
	if table == "mangle" {
		changes, err = earlyClassification(chains, mark, remove)
		if err != nil {
			return err
		}
	}
	for _, rule := range wanted {
		rows := chains[rule.chain]
		anchor := ruleAnchor(rows, rule.position)
		var matches []int
		for i, row := range rows {
			if hasComment(row, rule.comment) {
				matches = append(matches, i)
			}
		}
		if !remove && len(matches) == 1 && (matches[0] == 0 && rule.position == "first" || matches[0] < anchor && rule.position != "first") {
			continue
		}
		for i := len(matches) - 1; i >= 0; i-- {
			pos := matches[i]
			// Delete by exact saved specification. Failure leaves the previous
			// table intact if another integration changed it mid-transaction.
			changes = append(changes, "-D "+rule.chain+" "+rows[pos])
			rows = slices.Delete(rows, pos, pos+1)
		}
		if !remove {
			pos := ruleAnchor(rows, rule.position)
			spec := rule.spec()
			changes = append(changes, fmt.Sprintf("-I %s %d %s", rule.chain, pos+1, spec))
			rows = slices.Insert(rows, pos, spec)
		}
		chains[rule.chain] = rows
	}
	return restoreTable(binary, table, changes)
}

func reconcileKernel(mark string, nativeTable int) error {
	if strconv.Itoa(nativeTable) == tunnelTable {
		return fmt.Errorf("native policy uses reserved table %s", tunnelTable)
	}
	if _, err := currentTunnelRoute(false); err != nil {
		return err
	}
	for _, family := range []string{"-6", "-4"} {
		if err := syncRules(family, mark, false); err != nil {
			return err
		}
		for _, table := range []string{"mangle", "nat", "filter"} {
			if err := syncFirewall(family, table, mark, false); err != nil {
				return err
			}
		}
	}
	return syncTunnelRoute(false)
}

func clearKernel(mark string, nativeTable int) error {
	if mark == "" || strconv.Itoa(nativeTable) == tunnelTable {
		return nil
	}
	var errs []error
	errs = append(errs, syncTunnelRoute(true))
	for _, family := range []string{"-4", "-6"} {
		for _, table := range []string{"mangle", "nat", "filter"} {
			errs = append(errs, syncFirewall(family, table, mark, true))
		}
		errs = append(errs, syncRules(family, mark, true))
	}
	return errors.Join(errs...)
}
