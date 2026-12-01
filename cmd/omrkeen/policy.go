package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const policyHelper = "/opt/lib/omrkeen/current/policy.sh"

var nativePolicyStatus = regexp.MustCompile(`^OpenMPTCProuterKeen Policy[0-9]{1,2} mark=0x[0-9a-f]{1,8} table=[0-9]+ watcher=([0-9]+)$`)

func runPolicyCommand(action string) (string, error) {
	var cmd *exec.Cmd
	if action == "status" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd = exec.CommandContext(ctx, policyHelper, action)
	} else {
		// Native configuration writes must finish even if the browser disconnects.
		cmd = exec.Command(policyHelper, action)
	}
	output, err := cmd.Output()
	return strings.TrimSpace(string(output)), err
}

func policyState(run func(string) (string, error)) string {
	out, err := run("status")
	if errors.Is(err, os.ErrNotExist) {
		return "unavailable"
	}
	if err == nil && out == "disabled" {
		return "disabled"
	}
	if match := nativePolicyStatus.FindStringSubmatch(out); match != nil {
		if err != nil || match[1] == "0" {
			return "degraded"
		}
		return "enabled"
	}
	return "unknown"
}

func registerPolicy(mux *http.ServeMux, run func(string) (string, error)) {
	var operation sync.Mutex
	handle := func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Action string `json:"action"`
		}
		if r.Method == http.MethodPost {
			if !requestData(w, r, &input) {
				return
			}
			if input.Action != "enable" && input.Action != "disable" {
				failure(w, 400, "Неизвестное действие с политикой.")
				return
			}
		}
		if !operation.TryLock() {
			failure(w, 409, "Дождитесь завершения операции с политикой.")
			return
		}
		defer operation.Unlock()
		if input.Action != "" {
			// A full rule reconciliation can exceed the normal dashboard timeout.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(3 * time.Minute))
			if _, err := run(input.Action); err != nil {
				var exit interface{ ExitCode() int }
				switch {
				case errors.Is(err, os.ErrNotExist):
					failure(w, 503, "Модуль политик Keenetic недоступен.")
				case input.Action == "disable" && errors.As(err, &exit) && exit.ExitCode() == 3:
					failure(w, 409, "Перенесите привязанные устройства и сегменты в другую политику Keenetic, затем повторите удаление.")
				default:
					failure(w, 409, "Не удалось изменить политику Keenetic. Проверьте её состояние.")
				}
				return
			}
		}
		result(w, 200, map[string]string{"state": policyState(run)})
	}
	mux.HandleFunc("GET /api/policy", handle)
	mux.HandleFunc("POST /api/policy", handle)
}
