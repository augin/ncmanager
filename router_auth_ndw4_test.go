package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/argon2"
)

// ndw4FakeServer — серверная сторона обмена x-ndw4-interactive: проверяет
// proof как SCRAM-сервер (снимает маску через storedKey, сверяет
// sha3(clientKey) со storedKey). Формат обмена повторяет тест awg-manager.
type ndw4FakeServer struct {
	t                    *testing.T
	login                string
	storedKey, serverKey []byte
	salt, snonce         string
	cnonce               string
	phases               []string
	cookieSeen           bool
}

func newNDW4FakeServer(t *testing.T, login, password string) *ndw4FakeServer {
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte(password), salt, 2, 8, 1, 64)
	ck := ndw4HMAC(key, ndw4ClientKeyLabel)
	sk := sha3.Sum512(ck)
	return &ndw4FakeServer{
		t: t, login: login,
		storedKey: sk[:], serverKey: ndw4HMAC(key, ndw4ServerKeyLabel),
		salt: base64.StdEncoding.EncodeToString(salt), snonce: "c25vbmNl@abc%def",
	}
}

func (s *ndw4FakeServer) authMsg() string {
	return "login1=" + s.login + ",nonce1=" + s.cnonce +
		";iter2=2,memcost2=8,nonce2=" + s.snonce + ",salt2=" + s.salt +
		";login3=" + s.login + ",nonce3=" + s.snonce
}

// unmask снимает маску proof и проверяет, что клиент знает clientKey.
func (s *ndw4FakeServer) unmask(proofB64, msg string) bool {
	proof, _ := base64.StdEncoding.DecodeString(proofB64)
	ck := xorNDW4(proof, ndw4HMAC(s.storedKey, msg))
	sum := sha3.Sum512(ck)
	return len(proof) == 64 && bytes.Equal(sum[:], s.storedKey)
}

func (s *ndw4FakeServer) data(w http.ResponseWriter, v any) {
	j, _ := json.Marshal(v)
	w.Header().Set(ndw4DataHeader, base64.StdEncoding.EncodeToString(j))
	w.WriteHeader(http.StatusUnauthorized)
}

func (s *ndw4FakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.phases = append(s.phases, "GET")
		w.Header().Add("WWW-Authenticate", `x-ndw2-interactive realm="Keenetic" challenge="c0ffee"`)
		w.Header().Add("WWW-Authenticate", `x-ndw4-interactive endpoint="/auth" data="e30="`)
		w.Header().Set("X-NDM-Challenge", "c0ffee")
		w.Header().Set("X-NDM-Realm", "Keenetic")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if ck, err := r.Cookie("sid"); err == nil && ck.Value == "abc" {
		s.cookieSeen = true
	}
	var b map[string]string
	json.NewDecoder(r.Body).Decode(&b)
	switch {
	case b["password"] != "":
		s.phases = append(s.phases, "NDW2")
		w.WriteHeader(http.StatusUnauthorized)
	case b["proof"] != "":
		s.phases = append(s.phases, "P2")
		// Подпись отдаётся и на неверный proof (так на стенде), но не та —
		// клиент обязан сам понять это по несовпадению.
		key := s.serverKey
		if b["nonce"] != s.snonce || !s.unmask(b["proof"], s.authMsg()) {
			key = []byte("not the server key")
		}
		s.data(w, map[string]string{"signature": base64.StdEncoding.EncodeToString(ndw4HMAC(key, s.authMsg()))})
	case b["signature-proof"] != "":
		s.phases = append(s.phases, "P3")
		sig := base64.StdEncoding.EncodeToString(ndw4HMAC(s.serverKey, s.authMsg()))
		if b["nonce"] == s.snonce && s.unmask(b["signature-proof"], s.authMsg()+";signature4="+sig) {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	default:
		s.phases = append(s.phases, "P1")
		if b["login"] != s.login {
			// Неизвестный логин: 401 без X-NDM-Data.
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		s.cnonce = b["nonce"]
		if raw, err := base64.StdEncoding.DecodeString(s.cnonce); err != nil || len(raw) != 16 {
			s.t.Errorf("фаза 1: тело %v", b)
		}
		s.data(w, map[string]any{"salt": s.salt, "nonce": s.snonce, "iter": 2, "memcost": 8})
	}
}

func TestKeeneticAuthNDW4(t *testing.T) {
	srv := newNDW4FakeServer(t, "admin", "s3cret-pw")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	if err := keeneticAuth(newKeeneticClient(), ts.URL, "admin", "s3cret-pw"); err != nil {
		t.Fatalf("keeneticAuth: %v", err)
	}
	if got := fmt.Sprint(srv.phases); got != "[GET P1 P2 P3]" {
		t.Fatalf("фазы %s", got)
	}
	if !srv.cookieSeen {
		t.Error("POST без cookie из GET")
	}
}

// Неверный пароль: подпись сервера не сходится → authPermError без фазы 3
// и без отката на x-ndw2 (на 5.2 он с любым паролем 401).
func TestKeeneticAuthNDW4WrongPassword(t *testing.T) {
	srv := newNDW4FakeServer(t, "admin", "s3cret-pw")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	err := keeneticAuth(newKeeneticClient(), ts.URL, "admin", "wrong")
	var perm *authPermError
	if !errors.As(err, &perm) {
		t.Fatalf("err = %v, хотели authPermError", err)
	}
	if got := fmt.Sprint(srv.phases); got != "[GET P1 P2]" {
		t.Fatalf("фазы %s", got)
	}
}

// Неизвестный логин — неверные креды, а не сбой роутера: ни фазы 2, ни
// отката на x-ndw2 (тот засчитал бы ещё одну неудачу в lockout).
func TestKeeneticAuthNDW4UnknownLogin(t *testing.T) {
	srv := newNDW4FakeServer(t, "admin", "s3cret-pw")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	err := keeneticAuth(newKeeneticClient(), ts.URL, "nosuch", "x")
	var perm *authPermError
	if !errors.As(err, &perm) {
		t.Fatalf("err = %v, хотели authPermError", err)
	}
	if got := fmt.Sprint(srv.phases); got != "[GET P1]" {
		t.Fatalf("фазы %s", got)
	}
}

// 401 без данных на фазе 2 — сбой протокола, а не неверный пароль (тот
// приходит подписью): иначе поломка протокола засчитывалась бы в троттл.
func TestKeeneticAuthNDW4Phase2NoDataIsNotCredentials(t *testing.T) {
	srv := newNDW4FakeServer(t, "admin", "s3cret-pw")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && len(srv.phases) == 2 {
			srv.phases = append(srv.phases, "P2")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		srv.ServeHTTP(w, r)
	}))
	defer ts.Close()

	err := keeneticAuth(newKeeneticClient(), ts.URL, "admin", "s3cret-pw")
	var perm *authPermError
	if err == nil || errors.As(err, &perm) {
		t.Fatalf("err = %v, хотели сбой протокола (не authPermError)", err)
	}
}

// Схема распознаётся по первому слову WWW-Authenticate без учёта регистра;
// голое значение без параметров — тоже предложение ndw4.
func TestIsNDW4Offer(t *testing.T) {
	cases := []struct {
		hdr  []string
		ndw4 bool
	}{
		{[]string{`x-ndw2-interactive realm="K"`, `x-ndw4-interactive endpoint="/auth" data="e30="`}, true},
		{[]string{`X-NDW4-Interactive`}, true},
		{[]string{`x-ndw2-interactive realm="K"`}, false},
		{[]string{`x-ndw4-interactive-next endpoint="/auth"`}, false},
		{nil, false},
	}
	for _, tc := range cases {
		h := http.Header{}
		for _, v := range tc.hdr {
			h.Add("WWW-Authenticate", v)
		}
		if got := isNDW4Offer(h); got != tc.ndw4 {
			t.Errorf("%q: isNDW4Offer=%v, want %v", tc.hdr, got, tc.ndw4)
		}
	}
}

// Старый x-ndw2 (прошивки до 5.2) продолжает работать: GET отдаёт
// challenge/realm, POST с sha256(challenge + md5(login:realm:password)).
func TestKeeneticAuthLegacyNDW2(t *testing.T) {
	var gotPassword string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("X-NDM-Challenge", "c0ffee")
			w.Header().Set("X-NDM-Realm", "Keenetic")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		gotPassword = b["password"]
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	if err := keeneticAuth(newKeeneticClient(), ts.URL, "admin", "s3cret-pw"); err != nil {
		t.Fatalf("keeneticAuth: %v", err)
	}
	if gotPassword == "" || gotPassword == "s3cret-pw" {
		t.Fatalf("password = %q, хотели sha256-хэш", gotPassword)
	}
}
