//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"
)

const sampleNativeConfig = `! fixture
system
!
interface ISP
    ip global 1000
!
interface WifiMaster1/WifiStation0
    ip global 500
!
ip policy Policy0
    description Existing
    permit global ISP
!
ip policy Policy9
    description OpenMPTCProuterKeen
    no permit global ISP
    no permit global WifiMaster1/WifiStation0
!
ip hotspot
    host 02:00:00:00:00:01 policy Policy0
    policy Bridge2 Policy0
!
`

func TestNativeDenyOnlyPolicy(t *testing.T) {
	tests := []struct {
		name, add string
		ok        bool
	}{
		{"empty", "", true},
		{"positive permit", "    permit global ISP\n", false},
		{"route", "    route 0.0.0.0/0 ISP\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := parseNativeConfig(strings.Replace(sampleNativeConfig, "    no permit global ISP", tt.add+"    no permit global ISP", 1))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.denyOnly("Policy9"); (got == nil) != tt.ok {
				t.Fatalf("denyOnly: %v", got)
			}
			if cfg.bound["Policy9"] || !cfg.bound["Policy0"] {
				t.Fatal("incorrect native policy bindings")
			}
		})
	}
	for _, replacement := range []string{"", "!\ninterface AnotherWAN\n    ip global 300"} {
		cfg, err := parseNativeConfig(strings.Replace(sampleNativeConfig, "    no permit global ISP", replacement, 1))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.denyOnly("Policy9") == nil {
			t.Fatal("accepted incomplete native exclusions")
		}
	}
	if _, err := parseNativeConfig(strings.TrimSuffix(sampleNativeConfig, "!\n")); err == nil {
		t.Fatal("accepted truncated configuration")
	}
}

func TestNativeOwnershipAndAssignments(t *testing.T) {
	for _, binding := range []string{"host 02:00:00:00:00:01 policy Policy9", "policy Bridge2 Policy9"} {
		cfg, err := parseNativeConfig(strings.Replace(sampleNativeConfig, "policy Bridge2 Policy0", binding, 1))
		if err != nil || !cfg.bound["Policy9"] {
			t.Fatalf("unrecognized assignment %q: %v", binding, err)
		}
	}
	cfg, err := parseNativeConfig(strings.Replace(sampleNativeConfig, "description Existing", "description "+nativeDescription, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.owned("Policy9"); err == nil {
		t.Fatal("accepted duplicate ownership label")
	}
	cfg, err = parseNativeConfig(sampleNativeConfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"Policy0", "Policy11", "Policy9\nno ip policy Policy0"} {
		if _, err := cfg.owned(id); err == nil {
			t.Fatalf("accepted foreign policy %q", id)
		}
	}
}

func TestNativeDynamicStatus(t *testing.T) {
	const status = "   policy, name = Policy9, description = OpenMPTCProuterKeen: \n mark: 0FFFFABC\n table4: 4200\n route4:\n table6: 4200\n"
	mark, table, err := parseNativeStatus("Policy9", status)
	if err != nil || mark != "0xffffabc" || table != 4200 {
		t.Fatalf("status: %q, %d, %v", mark, table, err)
	}
	for _, bad := range []string{
		strings.Replace(status, "Policy9", "Policy0", 1), strings.Replace(status, "table4: 4200", "table4: 254", 1),
		strings.Replace(status, "0FFFFABC", "0", 1), strings.Replace(status, nativeDescription, "Existing", 1), status + status,
	} {
		if _, _, err := parseNativeStatus("Policy9", bad); err == nil {
			t.Fatal("accepted ambiguous or incomplete runtime policy")
		}
	}
}

func TestNativeRequiresCreationAcknowledgement(t *testing.T) {
	const id = "Policy9"
	if !confirmedNativeCreation("  Network::PolicyTable: Created policy \"Policy9\".\n", id) {
		t.Fatal("documented creation reply rejected")
	}
	for _, response := range []string{"", "entered configuration context", "Network::PolicyTable: Created policy \"Policy90\".", "Network::PolicyTable: selected policy \"Policy9\"."} {
		if confirmedNativeCreation(response, id) {
			t.Fatalf("unowned profile accepted: %q", response)
		}
	}
}

// Model NDM's separate create/enter command, including its successful exit
// code for CLI-level errors and its ANSI sequences in noninteractive output.
func TestNativeLifecycle(t *testing.T) {
	for _, failure := range []string{"", "description", "no permit", "save"} {
		t.Run("failure="+failure, func(t *testing.T) {
			var exists, bound, saved bool
			var clauses []string
			var failOnce = failure
			original := runNativeCommand
			t.Cleanup(func() { runNativeCommand = original })
			runNativeCommand = func(name string, args ...string) (string, error) {
				if name != "ndmc" || len(args) != 2 || args[0] != "-c" {
					t.Fatal("unexpected runner arguments")
				}
				c := args[1]
				ok := "\x1b[K"
				ndmError := "\x1b[KNetwork::PolicyTable error[123]: failed"
				if failOnce != "" && strings.Contains(c, failOnce) {
					failOnce = ""
					return ndmError, nil
				}
				switch {
				case c == "show running-config":
					raw := "system\n!\ninterface ISP\n    ip global 1000\n!\n"
					if exists {
						raw += "ip policy Policy0\n"
						for _, v := range clauses {
							raw += "    " + v + "\n"
						}
						raw += "!\n"
					}
					if bound {
						raw += "ip hotspot\n    policy Bridge2 Policy0\n!\n"
					}
					return raw + ok, nil
				case c == "ip policy Policy0":
					if exists {
						return ok, nil
					}
					exists = true
					return ok + "Network::PolicyTable: Created policy \"Policy0\".", nil
				case strings.HasPrefix(c, "ip policy Policy0 "):
					if !exists {
						return ndmError, nil
					}
					clauses = append(clauses, strings.TrimPrefix(c, "ip policy Policy0 "))
					return ok, nil
				case c == "no ip policy Policy0" && exists:
					if bound {
						t.Fatal("deleted an assigned policy")
					}
					exists = false
					return ok, nil
				case c == "system configuration save":
					saved = true
					return ok, nil
				}
				t.Fatal("unexpected ndm command", c)
				return "", nil
			}
			id, err := createNative()
			if failure != "" {
				if err == nil || exists || id != "" {
					t.Fatalf("rollback: id=%q exists=%t err=%v", id, exists, err)
				}
				return
			}
			if err != nil || !exists || !saved || id != "Policy0" {
				t.Fatalf("created: %q, %t, %v", id, exists, err)
			}
			bound = true
			if !errors.Is(checkUnassigned(id), errAssigned) || !errors.Is(deleteNative(id), errAssigned) {
				t.Fatal("bound deletion allowed")
			}
			bound = false
			failOnce = "save"
			if deleteNative(id) == nil || exists {
				t.Fatal("save failure hidden")
			}
			if checkUnassigned(id) != nil || deleteNative(id) != nil {
				t.Fatal("partial removal cannot be retried")
			}
		})
	}
}
