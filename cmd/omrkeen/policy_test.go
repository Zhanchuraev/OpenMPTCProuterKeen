package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

type policyExit int

func (e policyExit) ExitCode() int { return int(e) }
func (policyExit) Error() string   { return "private diagnostic" }

func TestPolicyStates(t *testing.T) {
	active := "OpenMPTCProuterKeen Policy9 mark=0xffffffa table=79 watcher="
	for _, tc := range []struct {
		output string
		err    error
		want   string
	}{
		{"", os.ErrNotExist, "unavailable"},
		{"disabled", nil, "disabled"},
		{active + "31", nil, "enabled"},
		{active + "0", nil, "degraded"},
		{active + "31", errors.New("private diagnostic"), "degraded"},
		{"private diagnostic", nil, "unknown"},
	} {
		got := policyState(func(action string) (string, error) {
			if action != "status" {
				t.Fatal(action)
			}
			return tc.output, tc.err
		})
		if got != tc.want {
			t.Fatalf("got %s, want %s", got, tc.want)
		}
	}
}

func TestPolicyActions(t *testing.T) {
	active := false
	assigned := false
	var calls []string
	mux := http.NewServeMux()
	registerPolicy(mux, func(action string) (string, error) {
		calls = append(calls, action)
		switch action {
		case "status":
			if active {
				return "OpenMPTCProuterKeen Policy3 mark=0xa table=43 watcher=4", nil
			}
			return "disabled", nil
		case "enable":
			active = true
		case "disable":
			if assigned {
				return "", policyExit(3)
			}
			active = false
		default:
			t.Fatal("unexpected action", action)
		}
		return "private diagnostic", nil
	})
	call := func(action string, code int, substring string, expected ...string) {
		t.Helper()
		calls = nil
		w := httptest.NewRecorder()
		w.Header().Set("Content-Language", "en")
		r := httptest.NewRequest("POST", "/api/policy", strings.NewReader(action))
		mux.ServeHTTP(w, r)
		if w.Code != code || !strings.Contains(w.Body.String(), substring) || strings.Contains(w.Body.String(), "private") || !slices.Equal(calls, expected) {
			t.Fatalf("status %d, body %s, calls %v", w.Code, w.Body.String(), calls)
		}
	}
	call(`{"action":"stop"}`, 400, "Unknown policy")
	call(`{"action":"enable","force":true}`, 400, "JSON")
	call(`{"action":"enable"}`, 200, "enabled", "enable", "status")
	assigned = true
	call(`{"action":"disable"}`, 409, "assigned devices", "disable")
	if !active {
		t.Fatal("disabled with assignments")
	}
	assigned = false
	call(`{"action":"disable"}`, 200, "disabled", "disable", "status")
}
