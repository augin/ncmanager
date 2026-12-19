package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"

	"golang.org/x/crypto/argon2"
)

// Вход x-ndw4-interactive (KeeneticOS/NetcrazeOS 5.2): SCRAM-подобный обмен
// на Argon2id + HMAC-SHA3-512 в три POST на /auth. Протокол повторяет
// реализацию awg-manager (internal/auth/ndw4.go), восстановленную по
// веб-интерфейсу 5.2 и проверенную на стенде.
//
// На 5.2 пароль хранится как ns3, поэтому старый x-ndw2 с верным паролем
// отвечает 401, хотя роутер его ещё объявляет, — при объявленном ndw4
// используется только он.

const (
	ndw4ClientKeyLabel = "NDW4 Interactive Client Key"
	ndw4ServerKeyLabel = "NDW4 Interactive Server Key"
	ndw4DataHeader     = "X-NDM-Data"
)

// errNDW4NoData — 401 без заголовка X-NDM-Data. На фазе 1 это неизвестный
// логин (неверные креды), на фазе 2 — сбой протокола.
var errNDW4NoData = errors.New("401 without " + ndw4DataHeader)

// ndw4Params — ответ фазы 1 (base64 JSON в X-NDM-Data). Memcost — в КиБ,
// как у argon2.IDKey.
type ndw4Params struct {
	Salt    string `json:"salt"`
	Nonce   string `json:"nonce"`
	Iter    uint32 `json:"iter"`
	Memcost uint32 `json:"memcost"`
}

// isNDW4Offer проверяет, объявляет ли роутер схему x-ndw4-interactive в
// WWW-Authenticate. Схема — первое слово значения, без учёта регистра.
func isNDW4Offer(h http.Header) bool {
	for _, v := range h.Values("WWW-Authenticate") {
		scheme, _, _ := cutHeader(v)
		if equalFoldASCII(scheme, "x-ndw4-interactive") {
			return true
		}
	}
	return false
}

// cutHeader отделяет схему от параметров значения заголовка по первому
// пробелу (аналог strings.Cut).
func cutHeader(v string) (before, after string, found bool) {
	for i := 0; i < len(v); i++ {
		if v[i] == ' ' || v[i] == '\t' {
			return v[:i], v[i+1:], true
		}
	}
	return v, "", false
}

// equalFoldASCII сравнивает строки без учёта регистра (ASCII).
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// keeneticAuthNDW4 выполняет обмен x-ndw4-interactive: 3 POST на /auth.
// Куки из GET /auth и промежуточных ответов пересылает cookie jar клиента.
func keeneticAuthNDW4(httpClient *http.Client, authURL, login, password string) error {
	cnonce := make([]byte, 16)
	if _, err := rand.Read(cnonce); err != nil {
		return fmt.Errorf("ndw4: nonce: %v", err)
	}
	cnonceB64 := base64.StdEncoding.EncodeToString(cnonce)

	// Фаза 1: логин + client nonce → salt/nonce/iter/memcost в X-NDM-Data.
	var p ndw4Params
	err := ndw4Post(httpClient, authURL, map[string]string{
		"login": login, "nonce": cnonceB64,
	}, &p)
	// Неизвестный логин — 401 без X-NDM-Data: это неверные креды, а не сбой
	// роутера (иначе по коду было бы видно, какие логины существуют).
	if errors.Is(err, errNDW4NoData) {
		return &authPermError{fmt.Errorf("неверный логин или пароль")}
	}
	if err != nil {
		return fmt.Errorf("ndw4 фаза 1: %v", err)
	}
	salt, err := base64.StdEncoding.DecodeString(p.Salt)
	if err != nil || len(salt) != 16 || p.Nonce == "" || p.Iter == 0 || p.Memcost == 0 {
		return fmt.Errorf("ndw4 фаза 1: некорректные параметры")
	}

	key := argon2.IDKey([]byte(password), salt, p.Iter, p.Memcost, 1, 64)
	clientKey := ndw4HMAC(key, ndw4ClientKeyLabel)
	storedKey := sha3.Sum512(clientKey)
	serverKey := ndw4HMAC(key, ndw4ServerKeyLabel)
	authMsg := fmt.Sprintf("login1=%s,nonce1=%s;iter2=%d,memcost2=%d,nonce2=%s,salt2=%s;login3=%s,nonce3=%s",
		login, cnonceB64, p.Iter, p.Memcost, p.Nonce, p.Salt, login, p.Nonce)
	proof := xorNDW4(clientKey, ndw4HMAC(storedKey[:], authMsg))

	// Фаза 2: proof → подпись сервера.
	var sig struct {
		Signature string `json:"signature"`
	}
	if err := ndw4Post(httpClient, authURL, map[string]string{
		"login": login, "nonce": p.Nonce,
		"proof": base64.StdEncoding.EncodeToString(proof),
	}, &sig); err != nil {
		return fmt.Errorf("ndw4 фаза 2: %v", err)
	}
	// Подпись сервер отдаёт и на неверный пароль — просто не ту.
	// Несовпадение и есть «неверные креды»; фазу 3 тогда не шлём.
	got, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil || !hmac.Equal(got, ndw4HMAC(serverKey, authMsg)) {
		return &authPermError{fmt.Errorf("неверный логин или пароль")}
	}

	// Фаза 3: подтверждение подписи сервера.
	sigProof := xorNDW4(clientKey, ndw4HMAC(storedKey[:], authMsg+";signature4="+sig.Signature))
	if err := ndw4Post(httpClient, authURL, map[string]string{
		"login": login, "nonce": p.Nonce,
		"signature-proof": base64.StdEncoding.EncodeToString(sigProof),
	}, nil); err != nil {
		return fmt.Errorf("ndw4 фаза 3: %v", err)
	}
	return nil
}

// ndw4Post шлёт фазу обмена. dst != nil — промежуточная фаза: ждём 401 с
// X-NDM-Data; dst == nil — финальная: ждём 200, 401 = неверные креды.
func ndw4Post(httpClient *http.Client, authURL string, body map[string]string, dst any) error {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, authURL, bytes.NewReader(jsonBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", routerUserAgent())
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("запрос не выполнен: %v", err)
	}
	defer resp.Body.Close()

	if dst == nil {
		switch resp.StatusCode {
		case http.StatusOK:
			return nil
		case http.StatusUnauthorized:
			return &authPermError{fmt.Errorf("неверный логин или пароль")}
		}
		return fmt.Errorf("неожиданный ответ HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("неожиданный ответ HTTP %d", resp.StatusCode)
	}
	if resp.Header.Get(ndw4DataHeader) == "" {
		return errNDW4NoData
	}
	raw, err := base64.StdEncoding.DecodeString(resp.Header.Get(ndw4DataHeader))
	if err != nil {
		return fmt.Errorf("декодирование %s: %v", ndw4DataHeader, err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("декодирование %s: %v", ndw4DataHeader, err)
	}
	return nil
}

// routerUserAgent — User-Agent для запросов к роутеру.
func routerUserAgent() string {
	return "ncmanager/" + appVersion
}

func ndw4HMAC(key []byte, msg string) []byte {
	m := hmac.New(func() hash.Hash { return sha3.New512() }, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func xorNDW4(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}
