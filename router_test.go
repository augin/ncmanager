package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRouterBaseURLs(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		// IP — сначала http, затем https
		{"192.168.1.1", []string{"http://192.168.1.1", "https://192.168.1.1"}},
		{"10.0.0.1:8080", []string{"http://10.0.0.1:8080", "https://10.0.0.1:8080"}},
		// Домен — сначала https, затем http
		{"keenetik0.netcraze.pro", []string{"https://keenetik0.netcraze.pro", "http://keenetik0.netcraze.pro"}},
		{"router.local:8443", []string{"https://router.local:8443", "http://router.local:8443"}},
		// IPv6 оборачивается в скобки
		{"::1", []string{"http://[::1]", "https://[::1]"}},
		{"[::1]:8080", []string{"http://[::1]:8080", "https://[::1]:8080"}},
		// Явная схема используется как есть
		{"https://router.local", []string{"https://router.local"}},
		{"http://10.0.0.1/", []string{"http://10.0.0.1"}},
	}
	for _, tc := range cases {
		got := routerBaseURLs(tc.in)
		if len(got) != len(tc.want) {
			t.Errorf("routerBaseURLs(%q) = %v, want %v", tc.in, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("routerBaseURLs(%q) = %v, want %v", tc.in, got, tc.want)
				break
			}
		}
	}
}

func TestPreferIPv4(t *testing.T) {
	ips := []net.IPAddr{
		{IP: net.ParseIP("2a03:21c0::96")},
		{IP: net.ParseIP("185.162.93.96")},
		{IP: net.ParseIP("2a00:ab00::67")},
		{IP: net.ParseIP("87.228.71.67")},
	}
	got := preferIPv4(ips)
	want := []string{"185.162.93.96", "87.228.71.67", "2a03:21c0::96", "2a00:ab00::67"}
	for i := range want {
		if got[i].IP.String() != want[i] {
			t.Fatalf("preferIPv4()[%d] = %s, want %s (all: %v)", i, got[i].IP, want[i], got)
		}
	}
	// исходный слайс не мутируется
	if ips[0].IP.To16().String() != net.ParseIP("2a03:21c0::96").String() {
		t.Error("input slice must not be mutated")
	}
}

func TestRouterBaseURLsRemembersWorkingScheme(t *testing.T) {
	const host = "10.99.99.99"
	if got := routerBaseURLs(host); got[0] != "http://"+host {
		t.Fatalf("before remember: got %v, want http first", got)
	}
	rememberRouterScheme(host, "https")
	got := routerBaseURLs(host)
	if got[0] != "https://"+host || got[1] != "http://"+host {
		t.Errorf("after remember: got %v, want https first", got)
	}
}

func TestParseCIDRToMask(t *testing.T) {
	cases := []struct {
		in       string
		wantIP   string
		wantMask string
	}{
		{"10.0.0.5/24", "10.0.0.5", "255.255.255.0"},
		{"192.168.1.1/16", "192.168.1.1", "255.255.0.0"},
		{"10.0.0.2/32", "10.0.0.2", "255.255.255.255"},
		{"172.16.0.1/8", "172.16.0.1", "255.0.0.0"},
		{"bad", "", ""},
		{"", "", ""},
		{"10.0.0.0/24junk", "", ""},
	}
	for _, tc := range cases {
		ip, mask := parseCIDRToMask(tc.in)
		if ip != tc.wantIP || mask != tc.wantMask {
			t.Errorf("parseCIDRToMask(%q) = (%q, %q), want (%q, %q)", tc.in, ip, mask, tc.wantIP, tc.wantMask)
		}
	}

	if ip, mask := parseCIDRToMask("2001:db8::1/64"); ip != "" || mask != "" {
		t.Errorf("IPv6 must be rejected, got (%q, %q)", ip, mask)
	}
}

func TestParseComponentInfoDescription(t *testing.T) {
	info := parseComponentInfo("wireguard", map[string]any{
		"description": map[string]any{"EN": "WireGuard", "RU": "ВайрГард"},
	})
	if info.Description != "WireGuard" {
		t.Errorf("Description = %q, want WireGuard", info.Description)
	}
	if info.Name != "wireguard" {
		t.Errorf("Name = %q", info.Name)
	}

	// без EN — берём первое непустое значение
	info = parseComponentInfo("x", map[string]any{
		"description": map[string]any{"RU": "Текст"},
	})
	if info.Description != "Текст" {
		t.Errorf("fallback Description = %q", info.Description)
	}

	// описание строкой
	info = parseComponentInfo("x", map[string]any{"description": "Plain"})
	if info.Description != "Plain" {
		t.Errorf("string Description = %q", info.Description)
	}
}

func TestParseComponentInfoInstalled(t *testing.T) {
	cases := []struct {
		value any
		want  bool
	}{
		{true, true},
		{false, false},
		{"true", true},
		{"false", false},
		{"yes", true},
		{"no", false},
		{"on", true},
		{"off", false},
		{"1", true},
		{"0", false},
		{"1.2.3", true},   // версия — содержит цифры
		{"unknown", true}, // прочие значения считаются установленными
	}
	for _, tc := range cases {
		info := parseComponentInfo("c", map[string]any{"installed": tc.value})
		if info.Installed != tc.want {
			t.Errorf("installed=%v: Installed=%v, want %v", tc.value, info.Installed, tc.want)
		}
	}
}

func TestParseComponentInfoSize(t *testing.T) {
	info := parseComponentInfo("c", map[string]any{"size": float64(1024)})
	if info.Size != 1024 {
		t.Errorf("float size = %d, want 1024", info.Size)
	}
	info = parseComponentInfo("c", map[string]any{"size": "2048"})
	if info.Size != 2048 {
		t.Errorf("string size = %d, want 2048", info.Size)
	}
	info = parseComponentInfo("c", map[string]any{"size": "abc"})
	if info.Size != 0 {
		t.Errorf("garbage size = %d, want 0", info.Size)
	}
}

func TestFindComponent(t *testing.T) {
	comps := map[string]ComponentInfo{
		"wireguard": {Name: "wireguard", Installed: true},
		"dns-tls":   {Name: "dns-tls"},
	}

	if info, ok := findComponent(comps, "wireguard"); !ok || !info.Installed {
		t.Errorf("exact match failed: %+v %v", info, ok)
	}
	if info, ok := findComponent(comps, "DNS-TLS"); !ok || info.Name != "dns-tls" {
		t.Errorf("case-insensitive match failed: %+v %v", info, ok)
	}
	if _, ok := findComponent(comps, "missing"); ok {
		t.Error("missing component must not be found")
	}
}

func TestIsSystemComponent(t *testing.T) {
	for _, name := range []string{"firmware", "local", "component", "group", "sandbox", "changelog", "base"} {
		if !isSystemComponent(name) {
			t.Errorf("%q must be a system component", name)
		}
	}
	for _, name := range []string{"wireguard", "dns-tls", "user"} {
		if isSystemComponent(name) {
			t.Errorf("%q must NOT be a system component", name)
		}
	}
}

// newRouterTestEndpoints поднимает «живой» TLS-сервер на 127.0.0.2 и
// «чёрную дыру» (TCP принимает, TLS молчит) на 127.0.0.1 — на одном порту,
// для тестов выбора адреса роутера.
func newRouterTestEndpoints(t *testing.T) int {
	t.Helper()
	healthy, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 недоступен: %v", err)
	}
	port := healthy.Addr().(*net.TCPAddr).Port

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	_ = srv.Listener.Close()
	srv.Listener = healthy
	srv.StartTLS()
	t.Cleanup(srv.Close)

	black, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("blackhole listen: %v", err)
	}
	t.Cleanup(func() { black.Close() })
	go func() {
		for {
			c, err := black.Accept()
			if err != nil {
				return
			}
			_ = c // молчим: пробный хендшейк истекает по таймауту
		}
	}()
	return port
}

// cleanGoodIP убирает запомненный адрес, чтобы тесты не влияли друг на друга.
func cleanGoodIP(host string) {
	routerGoodIPMu.Lock()
	delete(routerGoodIP, host)
	routerGoodIPMu.Unlock()
}

// TestRouterDialContextSkipsBlackholeIP: DNS отдаёт мёртвый адрес первым —
// диалер обязан его пропустить (проба TLS) и уйти на живой.
func TestRouterDialContextSkipsBlackholeIP(t *testing.T) {
	port := newRouterTestEndpoints(t)

	oldLookup := routerLookupIP
	routerLookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("127.0.0.1")},
			{IP: net.ParseIP("127.0.0.2")},
		}, nil
	}
	defer func() { routerLookupIP = oldLookup }()
	cleanGoodIP("routertest.local")

	client := &http.Client{
		Transport: newRouterTransport(true),
		Timeout:   20 * time.Second,
	}
	resp, err := client.Get(fmt.Sprintf("https://routertest.local:%d/", port))
	if err != nil {
		t.Fatalf("запрос не прошёл (диалер не пропустил чёрную дыру?): %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Errorf("тело = %q, want ok", body)
	}
}

// TestRouterDialContextRemembersGoodIP: после успешного соединения адрес
// запоминается, и когда DNS в следующий раз отдаёт только мёртвый адрес
// (типичная ситуация с релеем KeenDNS), запрос всё равно идёт на живой.
func TestRouterDialContextRemembersGoodIP(t *testing.T) {
	port := newRouterTestEndpoints(t)
	cleanGoodIP("routertest.local")

	calls := 0
	oldLookup := routerLookupIP
	routerLookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		calls++
		if calls == 1 {
			// Первый запрос: в ответе есть и мёртвый, и живой адрес.
			return []net.IPAddr{
				{IP: net.ParseIP("127.0.0.1")},
				{IP: net.ParseIP("127.0.0.2")},
			}, nil
		}
		// Дальше DNS отдаёт ТОЛЬКО мёртвый адрес.
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	defer func() { routerLookupIP = oldLookup }()

	client := &http.Client{
		Transport: newRouterTransport(true),
		Timeout:   20 * time.Second,
	}
	url := fmt.Sprintf("https://routertest.local:%d/", port)

	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("первый запрос: %v", err)
	}
	resp.Body.Close()

	// Новое соединение (пул сбрасываем), DNS уже отдаёт только мёртвый.
	client.CloseIdleConnections()
	resp2, err := client.Get(url)
	if err != nil {
		t.Fatalf("второй запрос: запомненный живой адрес не сработал: %v", err)
	}
	defer resp2.Body.Close()
	body, _ := io.ReadAll(resp2.Body)
	if string(body) != "ok" {
		t.Errorf("тело = %q, want ok", body)
	}
}
