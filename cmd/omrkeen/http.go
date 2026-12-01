package main

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

func result(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func failure(w http.ResponseWriter, status int, msg string) {
	if w.Header().Get("Content-Language") == "en" {
		msg = english(msg)
	}
	result(w, status, map[string]string{"error": msg})
}
func requestData(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil || d.Decode(&struct{}{}) != io.EOF {
		failure(w, 400, "Некорректный JSON.")
		return false
	}
	return true
}
func sessionView(need, ok bool, s session) map[string]any {
	out := map[string]any{"authenticated": ok, "setupRequired": need}
	if ok {
		out["csrf"] = s.CSRF
	}
	return out
}

func apiHandler(host string, files fs.FS, e *Engine, a *auth) http.Handler {
	mux := http.NewServeMux()
	registerPolicy(mux, runPolicyCommand)
	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		need, s, ok := a.get(r)
		result(w, 200, sessionView(need, ok, s))
	})
	for _, path := range []string{"setup", "login"} {
		mux.HandleFunc("POST /api/"+path, func(w http.ResponseWriter, r *http.Request) {
			var c credentials
			if !requestData(w, r, &c) {
				return
			}
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			id, s, code, err := a.signIn(c, path == "setup", ip)
			if err != nil {
				failure(w, code, err.Error())
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: int(sessionLife.Seconds())})
			result(w, 200, sessionView(false, true, s))
		})
	}
	mux.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		a.logout(r)
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		result(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) { result(w, 200, e.publicConfig()) })
	mux.HandleFunc("PUT /api/config", func(w http.ResponseWriter, r *http.Request) {
		var input ConfigInput
		if !requestData(w, r, &input) {
			return
		}
		v, err := e.save(input)
		if err != nil {
			failure(w, 400, err.Error())
			return
		}
		result(w, 200, v)
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		s, err := e.status()
		if err != nil {
			failure(w, 500, "Не удалось получить состояние интерфейсов.")
			return
		}
		if w.Header().Get("Content-Language") == "en" {
			s.LastError = english(s.LastError)
		}
		result(w, 200, s)
	})
	for _, action := range []string{"start", "stop"} {
		mux.HandleFunc("POST /api/"+action, func(w http.ResponseWriter, r *http.Request) {
			var err error
			if action == "start" {
				err = e.start()
			} else {
				err = e.stop()
			}
			if err != nil {
				failure(w, 409, err.Error())
				return
			}
			result(w, 200, map[string]bool{"ok": true})
		})
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		failure(w, 404, "Неизвестный метод API.")
	})
	staticFiles := http.FileServer(http.FS(files))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		staticFiles.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "en") {
			w.Header().Set("Content-Language", "en")
		} else {
			w.Header().Set("Content-Language", "ru")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; base-uri 'none'")
		h := r.Host
		if v, _, err := net.SplitHostPort(h); err == nil {
			h = v
		}
		h = strings.Trim(h, "[]")
		if h != host && !(h == "localhost" && net.ParseIP(host).IsLoopback()) {
			failure(w, 403, "Открывайте панель по её локальному IP-адресу.")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			write := r.Method != "GET" && r.Method != "HEAD"
			if write {
				mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if mt != "application/json" {
					failure(w, 415, "Требуется application/json.")
					return
				}
				if origin := r.Header.Get("Origin"); origin != "" {
					u, err := url.Parse(origin)
					scheme := "http"
					if r.TLS != nil {
						scheme = "https"
					}
					if err != nil || u.Scheme != scheme || u.Host != r.Host || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
						failure(w, 403, "Запрос с другого сайта отклонён.")
						return
					}
				}
				if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
					failure(w, 403, "Запрос с другого сайта отклонён.")
					return
				}
			}
			switch r.URL.Path {
			case "/api/session", "/api/setup", "/api/login":
			default:
				_, s, ok := a.get(r)
				if !ok {
					failure(w, 401, "Войдите в панель.")
					return
				}
				if write && subtle.ConstantTimeCompare([]byte(s.CSRF), []byte(r.Header.Get("X-CSRF-Token"))) != 1 {
					failure(w, 403, "Обновите страницу для подтверждения запроса.")
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}
