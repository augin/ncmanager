package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type keeneticImportResult struct {
	Created    string
	Intersects string
	Messages   []string
}

const (
	// keeneticClientTimeout — базовый таймаут запросов к роутеру.
	keeneticClientTimeout = 60 * time.Second
	// keeneticRciDumpTimeout — таймаут для полных дампов /rci/
	// (object-groups, интерфейсы): на загруженных роутерах они
	// отдаются дольше обычных запросов.
	keeneticRciDumpTimeout = 120 * time.Second
	// routerDialTimeout — таймаут подключения к одному адресу роутера.
	// Часть ретрансляторов KeenDNS не отвечает вовсе, поэтому ждать
	// общий таймаут клиента на каждом адресе нельзя.
	routerDialTimeout = 8 * time.Second
	// keeneticAuthAttempts — количество попыток аутентификации на схему
	// при сетевых сбоях (каждая попытка — свежий DNS, другой ретранслятор).
	keeneticAuthAttempts = 2
)

// authPermError — ошибка аутентификации, при которой повтор бессмыслен
// (неверные учётные данные или роутер без NDMS auth).
type authPermError struct{ err error }

func (e *authPermError) Error() string { return e.err.Error() }
func (e *authPermError) Unwrap() error { return e.err }

// preferIPv4 упорядочивает адреса так, чтобы IPv4 шёл первым:
// туннелированный IPv6 до роутера часто очень медленный или недоступный.
func preferIPv4(ips []net.IPAddr) []net.IPAddr {
	sorted := make([]net.IPAddr, len(ips))
	copy(sorted, ips)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].IP.To4() != nil && sorted[j].IP.To4() == nil
	})
	return sorted
}

// routerGoodIPTTL — сколько помнится последний рабочий адрес роутера.
const routerGoodIPTTL = 30 * time.Minute

// routerRelayPoolMax — сколько рабочих релеев KeenDNS помнить глобально.
const routerRelayPoolMax = 8

// routerExtraDNSTimeout — таймаут резервного резолва через публичные DNS.
const routerExtraDNSTimeout = 2 * time.Second

type routerGoodIPEntry struct {
	ip net.IP
	ts time.Time
}

var (
	routerGoodIPMu sync.Mutex
	routerGoodIP   = map[string]routerGoodIPEntry{}
	// routerRelayGoodIPs — рабочие IP релеев KeenDNS, общие для всех
	// KeenDNS-доменов: релеи обслуживают любые имена *.netcraze.* /
	// *.keenetic.*, а DNS отдаёт случайное подмножество (иногда только
	// недоступный релей). Свежие адреса идут первыми, старые вытесняются.
	routerRelayGoodIPs []routerGoodIPEntry
	// routerExtraLookupIP — резервный резолв через публичные DNS; переменная
	// ради тестов.
	routerExtraLookupIP = lookupRouterExtraIPs
)

// keendnsZones — зоны KeenDNS/CrazeDNS: их имена отдаются облачными
// релеями, общими для этих зон.
var keendnsZones = []string{
	"keenetic.pro", "keenetic.link", "keenetic.name", "keenetic.io",
	"netcraze.pro", "netcraze.net", "netcraze.io", "netcraze.club", "crazedns.ru",
}

// isKeenDNSHost сообщает, что домен принадлежит зоне KeenDNS — для него
// имеет смысл пул общих релеев и резервный резолв.
func isKeenDNSHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, z := range keendnsZones {
		if h == z || strings.HasSuffix(h, "."+z) {
			return true
		}
	}
	return false
}

// rememberRouterGoodIP запоминает адрес, на котором соединение реально
// работало: релей KeenDNS отдаёт разные IP (среди них бывают мёртвые), и
// DNS в момент проверки может вернуть только мёртвый — тогда вспоминаем
// последний рабочий адрес и пробуем его первым.
func rememberRouterGoodIP(host string, ip net.IP) {
	routerGoodIPMu.Lock()
	routerGoodIP[host] = routerGoodIPEntry{ip: ip, ts: time.Now()}
	if isKeenDNSHost(host) {
		rememberRelayGoodIPLocked(ip)
	}
	routerGoodIPMu.Unlock()
}

// forgetRouterGoodIP убирает адрес из кеша после неудачного подключения,
// чтобы не тратить на него время при каждом следующем запросе.
func forgetRouterGoodIP(host string, ip net.IP) {
	routerGoodIPMu.Lock()
	if e, ok := routerGoodIP[host]; ok && e.ip.Equal(ip) {
		delete(routerGoodIP, host)
	}
	if isKeenDNSHost(host) {
		kept := routerRelayGoodIPs[:0]
		for _, e := range routerRelayGoodIPs {
			if !e.ip.Equal(ip) {
				kept = append(kept, e)
			}
		}
		routerRelayGoodIPs = kept
	}
	routerGoodIPMu.Unlock()
}

// rememberRelayGoodIPLocked добавляет релей в общий пул (вызывать под
// routerGoodIPMu): свежий в начало, дубли схлопываются, размер ограничен.
func rememberRelayGoodIPLocked(ip net.IP) {
	now := time.Now()
	out := make([]routerGoodIPEntry, 0, routerRelayPoolMax)
	out = append(out, routerGoodIPEntry{ip: ip, ts: now})
	for _, e := range routerRelayGoodIPs {
		if now.Sub(e.ts) > routerGoodIPTTL || e.ip.Equal(ip) {
			continue
		}
		if len(out) >= routerRelayPoolMax {
			break
		}
		out = append(out, e)
	}
	routerRelayGoodIPs = out
}

// sanitizeRouterIPs убирает пустые/неопределённые адреса (DNS KeenDNS иногда
// отдаёт 0.0.0.0), дубли и ставит IPv4 вперёд.
func sanitizeRouterIPs(ips []net.IPAddr) []net.IPAddr {
	seen := make(map[string]bool, len(ips))
	clean := make([]net.IPAddr, 0, len(ips))
	for _, a := range ips {
		if a.IP == nil || a.IP.IsUnspecified() {
			continue
		}
		key := a.IP.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		clean = append(clean, a)
	}
	return preferIPv4(clean)
}

// preferredRouterIPs — кандидаты для подключения: сначала запомненный
// рабочий адрес (и общий пул релеев KeenDNS), затем все из DNS в порядке
// preferIPv4 (без дублей и неопределённых адресов).
func preferredRouterIPs(host string, ips []net.IPAddr) []net.IPAddr {
	ordered := sanitizeRouterIPs(ips)
	now := time.Now()

	out := make([]net.IPAddr, 0, len(ordered)+routerRelayPoolMax+1)
	seen := make(map[string]bool, len(ordered)+routerRelayPoolMax+1)
	add := func(ip net.IP) {
		if ip == nil || ip.IsUnspecified() {
			return
		}
		key := ip.String()
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, net.IPAddr{IP: ip})
	}

	routerGoodIPMu.Lock()
	if e, ok := routerGoodIP[host]; ok && now.Sub(e.ts) <= routerGoodIPTTL {
		add(e.ip)
	}
	if isKeenDNSHost(host) {
		for _, e := range routerRelayGoodIPs {
			if now.Sub(e.ts) <= routerGoodIPTTL {
				add(e.ip)
			}
		}
	}
	routerGoodIPMu.Unlock()

	for _, a := range ordered {
		add(a.IP)
	}
	return out
}

// lookupRouterExtraIPs — резервный резолв KeenDNS-имени через публичные
// DNS: разные резолверы кешируют разные подмножества релеев, и если
// локальный DNS отдал только недоступный, другой даст живой адрес.
func lookupRouterExtraIPs(ctx context.Context, host string) []net.IPAddr {
	servers := []string{"1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"}
	type result []net.IPAddr
	ch := make(chan result, len(servers))
	for _, server := range servers {
		server := server
		go func() {
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, network, server)
				},
			}
			rctx, cancel := context.WithTimeout(ctx, routerExtraDNSTimeout)
			defer cancel()
			ips, err := r.LookupIPAddr(rctx, host)
			if err != nil {
				ch <- nil
				return
			}
			ch <- ips
		}()
	}
	var all []net.IPAddr
	for range servers {
		all = append(all, <-ch...)
	}
	return all
}

// routerTLSProbeTimeout — пробный TLS-хендшейк при выборе адреса роутера.
const routerTLSProbeTimeout = 3 * time.Second

// routerLookupIP выделено под переменную ради тестов выбора адреса.
var routerLookupIP = net.DefaultResolver.LookupIPAddr

// routerDialContext подключается к адресу роутера, пропуская «мёртвые» адреса.
//
// У KeenDNS за доменом обычно несколько IP-релеев, и один из них бывает
// чёрной дырой: TCP поднимается, а TLS-хендшейк висит молча (проверено на
// живом роутере: один IP отдаёт 401 за0,3с, второй молчит). curl в этом
// случае сам переключается на следующий адрес, а стандартный транспорт —
// нет: он упирается в TLSHandshakeTimeout и повторяет ту же ошибку.
// Поэтому для https адреса проверяются пробным хендшейком (checkTLS).
func routerDialContext(ctx context.Context, network, addr string, checkTLS bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := routerLookupIP(ctx, host)
	if err != nil {
		if !isKeenDNSHost(host) {
			return nil, err
		}
		ips = nil
	}

	tried := make(map[string]bool)
	var firstErr error
	try := func(candidates []net.IPAddr) (net.Conn, bool) {
		for _, ip := range candidates {
			key := ip.IP.String()
			if tried[key] {
				continue
			}
			tried[key] = true
			target := net.JoinHostPort(key, port)
			d := net.Dialer{Timeout: routerDialTimeout}
			conn, err := d.DialContext(ctx, network, target)
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", target, err)
				}
				forgetRouterGoodIP(host, ip.IP)
				continue
			}
			if !checkTLS {
				rememberRouterGoodIP(host, ip.IP)
				return conn, true
			}
			// Пробный хендшейк на отдельном соединении: транспорт делает свой,
			// поэтому здоровый адрес берём заново.
			probeErr := routerTLSProbe(ctx, conn, host)
			conn.Close()
			if probeErr != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", target, probeErr)
				}
				forgetRouterGoodIP(host, ip.IP)
				continue
			}
			fresh, err := d.DialContext(ctx, network, target)
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", target, err)
				}
				forgetRouterGoodIP(host, ip.IP)
				continue
			}
			rememberRouterGoodIP(host, ip.IP)
			return fresh, true
		}
		return nil, false
	}

	if conn, ok := try(preferredRouterIPs(host, ips)); ok {
		return conn, nil
	}

	// Все адреса из локального DNS отработали неудачно: для KeenDNS
	// пробуем резервный резолв через публичные DNS.
	if isKeenDNSHost(host) {
		if extra := routerExtraLookupIP(ctx, host); len(extra) > 0 {
			if conn, ok := try(preferredRouterIPs(host, extra)); ok {
				return conn, nil
			}
		}
	}

	if firstErr == nil {
		firstErr = fmt.Errorf("no addresses for %s", host)
	}
	return nil, firstErr
}

// routerTLSProbe — быстрый пробный TLS-хендшейк: отличает живой адрес от
// «TCP есть, TLS молчит». Сертификат здесь не проверяется — его проверяет
// сам транспорт при реальном запросе.
func routerTLSProbe(ctx context.Context, conn net.Conn, serverName string) error {
	deadline := time.Now().Add(routerTLSProbeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}
	return nil
}

// newRouterTransport создаёт транспорт с диалером routerDialContext.
// Флаг insecure одновременно означает «схема https» — для неё адреса
// проверяются пробным TLS-хендшейком (см. routerDialContext).
func newRouterTransport(insecure bool) *http.Transport {
	t := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return routerDialContext(ctx, network, addr, insecure)
		},
		MaxIdleConns:        10,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if insecure {
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return t
}

// routerSchemeCache хранит схему (http/https), с которой роутер уже
// отвечал успешно, чтобы при следующих подключениях не пробовать вторую.
var (
	routerSchemeMu    sync.Mutex
	routerSchemeCache = make(map[string]string)
)

func rememberRouterScheme(domain, scheme string) {
	routerSchemeMu.Lock()
	routerSchemeCache[strings.ToLower(strings.TrimSpace(domain))] = scheme
	routerSchemeMu.Unlock()
}

func cachedRouterScheme(domain string) string {
	routerSchemeMu.Lock()
	defer routerSchemeMu.Unlock()
	return routerSchemeCache[strings.ToLower(strings.TrimSpace(domain))]
}

// routerBaseURLs возвращает кандидатов базовых URL для подключения к
// роутеру в порядке предпочтения. Явная схема в адресе (http:// или
// https://) используется как есть. Для IP-адреса сначала пробуется http,
// для доменного имени — https. Если схема уже подтверждалась успешным
// подключением, она идёт первой.
func routerBaseURLs(domain string) []string {
	d := strings.TrimSpace(domain)
	lower := strings.ToLower(d)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		return []string{strings.TrimRight(d, "/")}
	}
	addr := d
	host := d
	if h, _, err := net.SplitHostPort(d); err == nil {
		host = h
	}
	schemes := []string{"https", "http"}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		schemes = []string{"http", "https"}
		// IPv6 без скобок оборачиваем: http://[::1]
		if net.ParseIP(d) != nil && strings.Contains(d, ":") {
			addr = "[" + d + "]"
		}
	}
	if cached := cachedRouterScheme(d); cached != "" && cached != schemes[0] {
		schemes = []string{cached, schemes[0]}
	}
	urls := make([]string, 0, len(schemes))
	for _, scheme := range schemes {
		urls = append(urls, scheme+"://"+addr)
	}
	return urls
}

func keeneticAuth(httpClient *http.Client, baseURL, login, password string) error {
	authURL := baseURL + "/auth"
	req, err := http.NewRequest("GET", authURL, nil)
	if err != nil {
		return fmt.Errorf("auth request failed: %v", err)
	}
	req.Header.Set("User-Agent", routerUserAgent())
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("connect failed: %v", err)
	}
	resp.Body.Close()

	// Не 401 (например, 302 на https от http или страница ошибки релея) —
	// транспортный сбой, а не «роутер без NDMS auth»: такую ошибку нужно
	// повторять (свежий DNS/другой релей), а не считать окончательной.
	if resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("GET /auth: неожиданный ответ HTTP %d", resp.StatusCode)
	}

	// KeeneticOS/NetcrazeOS 5.2+: схема x-ndw4-interactive (SCRAM-подобный
	// обмен), старый x-ndw2 на 5.2 отвечает 401 даже с верным паролем.
	if isNDW4Offer(resp.Header) {
		return keeneticAuthNDW4(httpClient, authURL, login, password)
	}

	challenge := strings.TrimSpace(resp.Header.Get("X-NDM-Challenge"))
	realm := strings.TrimSpace(resp.Header.Get("X-NDM-Realm"))
	if challenge == "" || realm == "" {
		return &authPermError{fmt.Errorf("роутер не поддерживает NDMS auth")}
	}

	md5Input := login + ":" + realm + ":" + password
	md5Hash := fmt.Sprintf("%x", md5.Sum([]byte(md5Input)))
	sha256Hash := fmt.Sprintf("%x", sha256.Sum256([]byte(challenge+md5Hash)))

	authPayload := map[string]string{"login": login, "password": sha256Hash}
	authBody, _ := json.Marshal(authPayload)
	req, _ = http.NewRequest("POST", authURL, bytes.NewReader(authBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", routerUserAgent())
	resp, err = httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("auth failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &authPermError{fmt.Errorf("auth failed (HTTP %d)", resp.StatusCode)}
	}
	return nil
}

func newKeeneticClient() *http.Client {
	return &http.Client{
		Jar:       mustCookieJar(),
		Timeout:   keeneticClientTimeout,
		Transport: newRouterTransport(false),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func mustCookieJar() *cookiejar.Jar {
	jar, _ := cookiejar.New(nil)
	return jar
}

// contextRoundTripper прокидывает контекст в каждый HTTP-запрос клиента:
// отмена контекста (кнопка «Отменить установку») прерывает и текущий
// запрос, а не ждёт его таймаута.
type contextRoundTripper struct {
	ctx  context.Context
	base http.RoundTripper
}

func (t *contextRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.ctx != nil {
		req = req.WithContext(t.ctx)
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

func keeneticSetupClient(domain, login, password string) (*http.Client, string, error) {
	return keeneticSetupClientCtx(context.Background(), domain, login, password)
}

// keeneticSetupClientCtx — как keeneticSetupClient, но с контекстом:
// отмена прерывает авторизацию и все последующие запросы клиента.
func keeneticSetupClientCtx(ctx context.Context, domain, login, password string) (*http.Client, string, error) {
	var errs []string
	for _, baseURL := range routerBaseURLs(domain) {
		for attempt := 1; attempt <= keeneticAuthAttempts; attempt++ {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			client := newKeeneticClient()
			if strings.HasPrefix(baseURL, "https://") {
				client.Transport = newRouterTransport(true)
			}
			client.Transport = &contextRoundTripper{ctx: ctx, base: client.Transport}
			err := keeneticAuth(client, baseURL, login, password)
			if err == nil {
				rememberRouterScheme(domain, strings.SplitN(baseURL, "://", 2)[0])
				return client, baseURL, nil
			}
			errs = append(errs, fmt.Sprintf("%s (попытка %d): %v", baseURL, attempt, err))
			// Повторяем только сетевые сбои (мёртвый ретранслятор KeenDNS,
			// таймаут): каждая попытка делает свежий DNS-запрос и попадает
			// на другой узел. При отклонённых учётных данных повторы
			// бессмысленны и могут привести к блокировке на роутере.
			var perm *authPermError
			if errors.As(err, &perm) {
				break
			}
		}
	}
	return nil, "", fmt.Errorf("auth failed for %s: %s", domain, strings.Join(errs, "; "))
}

// keeneticGetWithTimeout выполняет GET с таймаутом, отличным от базового
// таймаута клиента (например, для полных дампов /rci/).
func keeneticGetWithTimeout(httpClient *http.Client, url string, timeout time.Duration) (*http.Response, error) {
	c := *httpClient
	c.Timeout = timeout
	return c.Get(url)
}

func keeneticRciPost(httpClient *http.Client, baseURL string, payload any) ([]byte, int, error) {
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", baseURL+"/rci/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("rci request failed: %v", err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return data, resp.StatusCode, nil
}

func keeneticSave(httpClient *http.Client, baseURL string) error {
	payload := map[string]any{
		"system": map[string]any{
			"configuration": map[string]any{"save": "1"},
		},
	}
	data, status, err := keeneticRciPost(httpClient, baseURL, payload)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("save failed (HTTP %d): %s", status, strings.TrimSpace(string(data)))
	}
	time.Sleep(150 * time.Millisecond)
	return nil
}

func keeneticGetInterfaces(httpClient *http.Client, baseURL string) (map[string]string, error) {
	resp, err := keeneticGetWithTimeout(httpClient, baseURL+"/rci/", keeneticRciDumpTimeout)
	if err != nil {
		return nil, fmt.Errorf("get interfaces failed: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)

	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("parse interfaces failed: %v", err)
	}
	interfaces, ok := parsed["interface"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no interface section in response")
	}
	result := make(map[string]string)
	for name, iface := range interfaces {
		ifaceMap, ok := iface.(map[string]any)
		if !ok {
			continue
		}
		desc, _ := ifaceMap["description"].(string)
		result[name] = desc
	}
	return result, nil
}

func keeneticGetObjectGroups(httpClient *http.Client, baseURL string) ([]string, error) {
	resp, err := keeneticGetWithTimeout(httpClient, baseURL+"/rci/", keeneticRciDumpTimeout)
	if err != nil {
		return nil, fmt.Errorf("get object-groups failed: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)

	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("parse object-groups failed: %v", err)
	}
	og, ok := parsed["object-group"].(map[string]any)
	if !ok {
		return nil, nil
	}
	fqdn, ok := og["fqdn"].(map[string]any)
	if !ok {
		return nil, nil
	}
	var names []string
	for name := range fqdn {
		names = append(names, name)
	}
	return names, nil
}

func keeneticRemoveInterface(httpClient *http.Client, baseURL, ifaceName string) error {
	payload := map[string]any{
		"interface": map[string]any{
			"name": ifaceName,
			"no":   true,
		},
	}
	body, status, err := keeneticRciPost(httpClient, baseURL, payload)
	if err != nil {
		return err
	}
	respStr := strings.TrimSpace(string(body))
	if status != http.StatusOK {
		return fmt.Errorf("remove interface failed (HTTP %d): %s", status, respStr)
	}
	log.Printf("RCI removeInterface: removed %s", ifaceName)
	time.Sleep(200 * time.Millisecond)
	return nil
}

func getActualServerPublicKey() string {
	out, err := execWithTimeout(5*time.Second, "wg", "show", "wg0", "public-key")
	if err != nil {
		log.Printf("getActualServerPublicKey: wg show public-key failed: %v", err)
		return ""
	}
	pub := strings.TrimSpace(string(out))
	if pub != "" && pub != "(hidden)" && pub != "(none)" && len(pub) == 44 {
		return pub
	}
	log.Printf("getActualServerPublicKey: empty/invalid (%q)", pub)
	return ""
}

func applyServerPrivateKey(priv string) error {
	tmp, err := os.CreateTemp("", "wg-priv-*.key")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(priv); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	out, err := execWithTimeout(5*time.Second, "wg", "set", "wg0", "private-key", tmpName)
	if err != nil {
		return fmt.Errorf("wg set private-key failed: %v, output: %s", err, string(out))
	}
	return nil
}

func getActualServerPrivateKey() string {
	out, err := execWithTimeout(5*time.Second, "wg", "show", "wg0", "private-key")
	if err != nil {
		log.Printf("getActualServerPrivateKey: wg show private-key failed: %v", err)
		return ""
	}
	priv := strings.TrimSpace(string(out))
	if priv != "" && priv != "(hidden)" && priv != "(none)" && len(priv) == 44 {
		if len(priv) >= 8 {
			log.Printf("getActualServerPrivateKey: synced (starts %s)", priv[:8])
		}
		return priv
	}
	log.Printf("getActualServerPrivateKey: empty/invalid (%q)", priv)
	return ""
}

func syncServerKeyFromRunning() {
	actualPriv := getActualServerPrivateKey()
	if actualPriv == "" {
		log.Printf("syncServerKey: no running interface, keeping existing key")
		return
	}
	if err := savePrivateKey(serverPrivateKeyFile, actualPriv); err != nil {
		log.Printf("syncServerKey: failed to save: %v", err)
		return
	}
	actualPub := getActualServerPublicKey()
	pubLog := actualPub
	if len(pubLog) > 12 {
		pubLog = pubLog[:12]
	}
	log.Printf("syncServerKey: synced pubkey=%s...", pubLog)
}

func parseCIDRToMask(cidr string) (string, string) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil || ipnet == nil {
		return "", ""
	}
	ip = ip.To4()
	if ip == nil {
		return "", ""
	}
	mask := ipnet.Mask
	if len(mask) == 4 {
		return ip.String(), fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3])
	}
	return ip.String(), "255.255.255.255"
}

func keeneticEnableComponent(httpClient *http.Client, baseURL, name string) error {
	installPayload := map[string]any{
		"components": map[string]any{
			"install": []any{
				map[string]any{"component": name},
			},
		},
	}
	if pBytes, err2 := json.Marshal(installPayload); err2 == nil {
		log.Printf("RCI enableComponent %s install payload: %s", name, string(pBytes))
	}
	body, status, err := keeneticRciPost(httpClient, baseURL, installPayload)
	respStr := strings.TrimSpace(string(body))
	if err != nil {
		return fmt.Errorf("install failed for %s: %v", name, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("install %s failed (HTTP %d): %s", name, status, respStr)
	}
	if strings.Contains(respStr, `"status":"error"`) {
		return fmt.Errorf("install %s command error: %s", name, respStr)
	}
	if respStr != "" && respStr != "{}" && respStr != "[]" {
		log.Printf("RCI enableComponent %s install response: %s", name, respStr)
	}

	commitPayload := map[string]any{
		"components": map[string]any{
			"commit": map[string]any{},
		},
	}
	body, status, err = keeneticRciPost(httpClient, baseURL, commitPayload)
	respStr = strings.TrimSpace(string(body))
	if err != nil {
		return fmt.Errorf("commit failed for %s: %v", name, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("commit %s failed (HTTP %d): %s", name, status, respStr)
	}
	if respStr != "" && respStr != "{}" && respStr != "[]" {
		log.Printf("RCI enableComponent %s commit response: %s", name, respStr)
	}

	log.Printf("RCI enableComponent: %s", name)
	time.Sleep(200 * time.Millisecond)
	return nil
}

func keeneticBatchInstallComponents(httpClient *http.Client, baseURL string, names []string) error {
	if len(names) == 0 {
		return nil
	}

	installItems := make([]any, 0, len(names))
	for _, name := range names {
		installItems = append(installItems, map[string]any{
			"component": name,
		})
	}
	payload := map[string]any{
		"components": map[string]any{
			"install": installItems,
		},
	}
	if pBytes, err2 := json.Marshal(payload); err2 == nil {
		log.Printf("RCI batchInstallComponents install payload: %s", string(pBytes))
	}
	body, status, err := keeneticRciPost(httpClient, baseURL, payload)
	respStr := strings.TrimSpace(string(body))
	if err != nil {
		return fmt.Errorf("install phase failed: %v", err)
	}
	if status != http.StatusOK && status != http.StatusAccepted {
		return fmt.Errorf("install phase rejected HTTP %d: %s", status, respStr)
	}
	if strings.Contains(respStr, `"status":"error"`) {
		return fmt.Errorf("install command error: %s", respStr)
	}
	log.Printf("RCI batchInstallComponents install response: %s", respStr)

	commitPayload := map[string]any{
		"components": map[string]any{
			"commit": map[string]any{},
		},
	}
	if pBytes, err2 := json.Marshal(commitPayload); err2 == nil {
		log.Printf("RCI batchInstallComponents commit payload: %s", string(pBytes))
	}
	body, status, err = keeneticRciPost(httpClient, baseURL, commitPayload)
	respStr = strings.TrimSpace(string(body))
	if err != nil {
		return fmt.Errorf("commit phase failed: %v", err)
	}
	if status != http.StatusOK && status != http.StatusAccepted {
		return fmt.Errorf("commit phase rejected HTTP %d: %s", status, respStr)
	}
	log.Printf("RCI batchInstallComponents commit response: %s", respStr)

	return nil
}

type ComponentInfo struct {
	Name         string
	Description  string
	Installed    bool
	RawInstalled string
	Size         int
}

// keeneticGetComponents запрашивает список компонентов у роутера.
//
// Пустой или неполный ответ — типичный сбой медленного пути до роутера
// (встречался на KeenDNS): такие ошибки повторяем один раз, а в текст// ошибки кладём кусок реального тела ответа, иначе непонятно, что роутер
// вернул. Транспортные ошибки не повторяем — они и так долгие.
func keeneticGetComponents(httpClient *http.Client, baseURL string) (map[string]ComponentInfo, error) {
	payload := map[string]any{
		"components": map[string]any{
			"list": map[string]any{},
		},
	}

	var lastErr error
	for attempt := 1; attempt <= 2; attempt++ {
		if attempt > 1 {
			time.Sleep(1500 * time.Millisecond)
		}

		body, status, err := keeneticRciPost(httpClient, baseURL, payload)
		if err != nil {
			return nil, fmt.Errorf("components list request failed: %v", err)
		}
		if status != http.StatusOK {
			lastErr = fmt.Errorf("components list HTTP %d: %s", status, responseSnippet(body))
			continue
		}

		result, perr := parseComponentsResponse(body)
		if perr == nil {
			log.Printf("RCI keeneticGetComponents: found %d components", len(result))
			return result, nil
		}
		lastErr = perr
	}
	return nil, lastErr
}

// parseComponentsResponse разбирает ответ components/list. В ошибку попадает
// обрезанное тело ответа — чтобы по сообщению было видно, что реально
// пришло от роутера.
func parseComponentsResponse(body []byte) (map[string]ComponentInfo, error) {
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("components list parse error: %s", responseSnippet(body))
	}

	result := make(map[string]ComponentInfo)

	comps, ok := resp["components"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no components key in response: %s", responseSnippet(body))
	}
	list, ok := comps["list"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no components.list key in response: %s", responseSnippet(body))
	}

	if componentDict, ok := list["component"].(map[string]any); ok {
		for name, data := range componentDict {
			if compMap, ok := data.(map[string]any); ok {
				info := parseComponentInfo(name, compMap)
				result[name] = info
			}
		}
	}

	for name, data := range list {
		if name == "component" || name == "continued" || name == "firmware" || name == "sandbox" || name == "local" || name == "group" || name == "changelog" {
			continue
		}
		if compMap, ok := data.(map[string]any); ok {
			if _, exists := result[name]; !exists {
				info := parseComponentInfo(name, compMap)
				result[name] = info
			}
		}
	}

	if len(result) == 0 {
		return nil, fmt.Errorf("no components found in response: %s", responseSnippet(body))
	}
	return result, nil
}

// responseSnippet — обрезанное тело ответа для сообщений об ошибках.
func responseSnippet(body []byte) string {
	s := strings.Join(strings.Fields(string(body)), " ")
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	if s == "" {
		return "<пусто>"
	}
	return s
}

func isSystemComponent(name string) bool {
	systemComponents := map[string]bool{
		"firmware": true, "local": true, "component": true, "group": true,
		"sandbox": true, "changelog": true, "base": true,
	}
	return systemComponents[name]
}

func parseComponentInfo(name string, compMap map[string]any) ComponentInfo {
	info := ComponentInfo{Name: name}
	if descObj, ok := compMap["description"].(map[string]any); ok {
		if enDesc, ok := descObj["EN"].(string); ok {
			info.Description = enDesc
		} else {
			for _, v := range descObj {
				if s, ok := v.(string); ok && s != "" {
					info.Description = s
					break
				}
			}
		}
	} else if descStr, ok := compMap["description"].(string); ok {
		info.Description = descStr
	}
	if installed, ok := compMap["installed"].(bool); ok {
		info.RawInstalled = fmt.Sprintf("%v", installed)
		info.Installed = installed
	} else if installedStr, ok := compMap["installed"].(string); ok && installedStr != "" {
		info.RawInstalled = installedStr
		lower := strings.ToLower(installedStr)
		switch lower {
		case "false", "0", "no", "off":
			info.Installed = false
		default:
			// "true"/"1"/"yes"/"on", версии вида "1.2.3" и прочие значения
			// означают установленный компонент.
			info.Installed = true
		}
	}
	if size, ok := compMap["size"].(float64); ok {
		info.Size = int(size)
	} else if sizeStr, ok := compMap["size"].(string); ok {
		if parsed, err := strconv.Atoi(sizeStr); err == nil {
			info.Size = parsed
		}
	}
	return info
}

func keeneticSetDnsRoutes(httpClient *http.Client, baseURL, wanIface string, enabled bool) error {
	val := "false"
	if enabled {
		val = "true"
	}
	payload := map[string]any{
		"interface": map[string]any{
			"name": wanIface,
			"ip": map[string]any{
				"dhcp": map[string]any{
					"client": map[string]any{
						"dns-routes": val,
					},
				},
			},
		},
	}
	body, status, err := keeneticRciPost(httpClient, baseURL, payload)
	if err != nil {
		return err
	}
	respStr := strings.TrimSpace(string(body))
	if status != http.StatusOK {
		return fmt.Errorf("set dns-routes failed (HTTP %d): %s", status, respStr)
	}
	log.Printf("RCI setDnsRoutes: iface=%s enabled=%v", wanIface, enabled)
	time.Sleep(200 * time.Millisecond)
	return nil
}
