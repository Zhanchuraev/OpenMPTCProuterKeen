package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
	"unicode/utf8"
)

const sessionLife = 8 * time.Hour
const cookieName = "omrkeen_session"
const passwordIterations = 600000

var loginName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)

type account struct {
	Username   string
	Salt, Hash []byte
}
type credentials struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	SetupCode string `json:"setupCode"`
}
type session struct {
	CSRF  string
	Until time.Time
}
type auth struct {
	mu       sync.Mutex
	dir      string
	admin    *account
	code     string
	sessions map[string]session
	failures map[string]attempts
	hashSlot chan struct{}
}
type attempts struct {
	Count int
	Until time.Time
}

func newAuth(dir string) (*auth, error) {
	a := &auth{dir: dir, sessions: map[string]session{}, failures: map[string]attempts{}, hashSlot: make(chan struct{}, 1)}
	var user account
	err := readJSON(filepath.Join(dir, "account.json"), &user)
	if err == nil {
		if !loginName.MatchString(user.Username) || len(user.Hash) != 32 || len(user.Salt) != 16 {
			return nil, errors.New("invalid account record")
		}
		a.admin = &user
		return a, nil
	}
	if !absent(err) {
		return nil, err
	}
	path := filepath.Join(dir, "setup-code")
	code, err := os.ReadFile(path)
	if absent(err) {
		a.code = rand.Text()
		if err = writePrivate(path, []byte(a.code)); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		if len(code) < 24 || len(code) > 128 {
			return nil, errors.New("invalid setup code file")
		}
		a.code = string(code)
	}
	return a, nil
}
func derive(password string, salt []byte) []byte {
	h, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, 32)
	if err != nil {
		panic(err)
	} // fixed valid hash, length and iteration parameters
	return h
}
func (a *auth) get(r *http.Request) (bool, session, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	need := a.admin == nil
	c, err := r.Cookie(cookieName)
	if err != nil {
		return need, session{}, false
	}
	ss, ok := a.sessions[c.Value]
	if !ok || time.Now().After(ss.Until) {
		delete(a.sessions, c.Value)
		return need, session{}, false
	}
	return need, ss, true
}
func (a *auth) signIn(creds credentials, isSetup bool, ip string) (string, session, int, error) {
	select {
	case a.hashSlot <- struct{}{}:
		defer func() { <-a.hashSlot }()
	default:
		return "", session{}, 429, errors.New("Подождите и повторите вход.")
	}
	a.mu.Lock()
	now := time.Now()
	for k, v := range a.failures {
		if !now.Before(v.Until) {
			delete(a.failures, k)
		}
	}
	at := a.failures[ip]
	if at.Count >= 8 || (at.Count == 0 && len(a.failures) >= 256) {
		a.mu.Unlock()
		return "", session{}, 429, errors.New("Слишком много попыток. Повторите через минуту.")
	}
	adm, code := a.admin, a.code
	a.mu.Unlock()
	if isSetup && adm != nil {
		return "", session{}, 409, errors.New("Учётная запись уже создана.")
	}
	if !isSetup && adm == nil {
		return "", session{}, 409, errors.New("Требуется первоначальная настройка.")
	}
	fail := func() (string, session, int, error) {
		a.mu.Lock()
		if at.Count == 0 {
			at.Until = now.Add(time.Minute)
		}
		at.Count++
		a.failures[ip] = at
		a.mu.Unlock()
		return "", session{}, 401, errors.New("Проверьте данные для входа.")
	}
	if isSetup && subtle.ConstantTimeCompare([]byte(code), []byte(creds.SetupCode)) != 1 {
		return fail()
	}
	if !loginName.MatchString(creds.Username) || utf8.RuneCountInString(creds.Password) < 12 || utf8.RuneCountInString(creds.Password) > 128 {
		if isSetup {
			return "", session{}, 400, errors.New("Логин: от 1 до 48 знаков A–Z, a–z, 0–9, точки, дефиса или подчёркивания. Пароль: от 12 до 128 символов.")
		}
		return fail()
	}
	if isSetup {
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		adm = &account{creds.Username, salt, derive(creds.Password, salt)}
		if err := saveJSON(filepath.Join(a.dir, "account.json"), adm); err != nil {
			return "", session{}, 500, errors.New("Не удалось сохранить учётную запись.")
		}
	} else {
		match := subtle.ConstantTimeCompare(adm.Hash, derive(creds.Password, adm.Salt))
		if match != 1 || adm.Username != creds.Username {
			return fail()
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if isSetup {
		a.admin = adm
		a.code = ""
		_ = os.Remove(filepath.Join(a.dir, "setup-code"))
	}
	delete(a.failures, ip)
	for id, v := range a.sessions {
		if !now.Before(v.Until) {
			delete(a.sessions, id)
		}
	}
	// Bound sessions even when a logged-in administrator creates many of them.
	if len(a.sessions) >= 16 {
		var oldest string
		var end time.Time
		for id, s := range a.sessions {
			if oldest == "" || s.Until.Before(end) {
				oldest = id
				end = s.Until
			}
		}
		delete(a.sessions, oldest)
	}
	id := rand.Text()
	s := session{rand.Text(), now.Add(sessionLife)}
	a.sessions[id] = s
	return id, s, 200, nil
}
func (a *auth) logout(r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
}
