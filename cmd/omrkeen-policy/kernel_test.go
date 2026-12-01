//go:build linux

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestEarlyExcludedMACUsesNativeClassificationOrder(t *testing.T) {
	const mark = "0xffffab3"
	const native = "_NDM_HOTSPOT_PREROUTING_MANGL"
	const otherMAC = "-m mac --mac-source AA:BB:CC:DD:EE:01"
	const ourMAC = "-m mac --mac-source AA:BB:CC:DD:EE:02"
	const tag = "omrkeen-policy-" + mark + "-class"
	nativeClass := []string{
		otherMAC + " -j RETURN",
		"-i br2 -j RETURN",
		ourMAC + " -j MARK --set-xmark " + mark + "/0xffffffff",
		ourMAC + " -j CONNMARK --save-mark --nfmask 0xffffffff --ctmask 0xffffffff",
		ourMAC + " -j RETURN",
	}
	desired := projectedClassifiers(nativeClass, mark, tag)
	if len(desired) != 4 || !strings.HasPrefix(desired[0], "-i br2 ") || !strings.Contains(desired[1], "-j MARK --set-xmark "+mark) || !strings.Contains(desired[2], "-j CONNMARK --save-mark") || !strings.HasSuffix(desired[3], "-j RETURN") {
		t.Fatalf("device-specific projection did not preserve the first interface match: %v", desired)
	}
	// With the policy assigned to a segment, previous individual exceptions
	// must retain their policy even when listed in XKeen's deny-MAC set.
	nativeClass = append(nativeClass, "-i br1 -j MARK --set-xmark "+mark+"/0xffffffff", "-i br1 -j RETURN")
	desired = projectedClassifiers(nativeClass, mark, tag)
	if !strings.HasPrefix(desired[0], otherMAC) || !strings.HasPrefix(desired[len(desired)-1], "-i br1 ") {
		t.Fatalf("segment projection did not retain an individual exception: %v", desired)
	}
	chains := map[string][]string{
		"PREROUTING": {"-m set --match-set xkeen_deny_mac src -j RETURN", "-j " + native},
		native:       nativeClass,
	}
	ops, err := earlyClassification(chains, mark, false)
	if err != nil || len(ops) == 0 || !strings.Contains(ops[len(ops)-1], "-I PREROUTING 1 ") {
		t.Fatalf("did not insert before the early return: %v %v", ops, err)
	}
	chains["OMRK_C_ffffab3"] = slices.Clone(desired)
	ops, err = earlyClassification(chains, mark, false)
	if err != nil || len(ops) > 0 {
		t.Fatalf("reconciling identical rules modified them: %v %v", ops, err)
	}
	chains["OMRK_C_ffffab3"] = append(chains["OMRK_C_ffffab3"], "-j DROP")
	if _, err := earlyClassification(chains, mark, true); err == nil {
		t.Fatal("foreign rule in owned chain should stop removal")
	}
}

func TestKeepIPv6InternetClosed(t *testing.T) {
	for _, family := range []string{"-4", "-6"} {
		rs := routeRules(family)
		if rs[0] != (policyRule{65, "", "prohibit"}) {
			t.Fatalf("missing terminal rule for %s", family)
		}
		for _, r := range rs[1:] {
			if r.to == "" && family == "-6" {
				t.Fatal("unconditional IPv6 lookup can fall back to a public WAN")
			}
			if r.to != "" && !strings.Contains(r.act, "suppress_prefixlength 0") {
				t.Fatal("a local destination could use the main default route")
			}
		}
	}
}
