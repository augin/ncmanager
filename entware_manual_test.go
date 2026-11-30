package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// Ручная проверка на живом роутере:
//
//	ENTWARE_TEST_PEER='Кембридж 151.4' go test -run TestEntwareManualProbe -v -timeout 5m
//	ENTWARE_TEST_PEER='Кембридж 151.4' ENTWARE_TEST_CHANGE=1 go test -run TestEntwareManualChange -v -timeout 15m
func manualPeer(t *testing.T) *Peer {
	name := os.Getenv("ENTWARE_TEST_PEER")
	if name == "" {
		t.Skip("ENTWARE_TEST_PEER не задан")
	}
	// Как в main(): без ключа loadPeers вернёт шифротекст вместо пароля.
	InitEncryptionKey()
	cfg, err := loadPeers()
	if err != nil {
		t.Fatalf("loadPeers: %v", err)
	}
	for i := range cfg.Peers {
		if cfg.Peers[i].Name == name {
			return &cfg.Peers[i]
		}
	}
	t.Fatalf("пир %q не найден", name)
	return nil
}

// TestEntwareManualProbe — read-only: доступность, компоненты, состояние
// Entware, архитектура и работает ли exec sh (echo-проба, ничего не меняет).
func TestEntwareManualProbe(t *testing.T) {
	peer := manualPeer(t)
	t.Logf("пир: %s, домен: %s, логин: %s", peer.Name, peer.RouterDomain, peer.RouterLogin)

	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	t.Logf("подключено: %s", baseURL)

	components, err := keeneticGetComponents(httpClient, baseURL)
	if err != nil {
		t.Fatalf("компоненты: %v", err)
	}
	opkg, found := findComponent(components, "opkg")
	t.Logf("компонент opkg: найден=%v установлен=%v (всего компонентов: %d)", found, opkg.Installed, len(components))

	showBody, cfgBody := entwareFetchState(httpClient, baseURL)
	t.Logf("Entware установлен: %v", entwareInstalled(showBody, cfgBody))
	t.Logf("show/opkg: %s", trimForLog(showBody, 300))
	t.Logf("opkg cfg: %s", trimForLog(cfgBody, 300))

	arch, err := entwareArch(httpClient, baseURL)
	if err != nil {
		t.Logf("arch: ошибка %v", err)
	} else {
		url, uerr := entwareInstallerForArch(arch)
		t.Logf("arch=%q installer=%v err=%v", arch, url, uerr)
	}

	// Безобидная проба RCI exec: echo ничего не меняет.
	probe := "manual-probe-777"
	body, status, err := rciPostTo(httpClient, baseURL, "", map[string]any{
		"exec": map[string]any{"path": "sh", "arg1": "-c", "arg2": "echo " + probe},
	})
	t.Logf("RCI exec echo: status=%d err=%v body=%s", status, err, trimForLog(body, 400))
	if err == nil && status == 200 && strings.Contains(string(body), probe) && !strings.Contains(string(body), "echo "+probe) {
		t.Logf("RCI exec sh: ВЫПОЛНЯЕТСЯ (вывод echo получен)")
	}

	// Проба /webcli/parse.
	combos := entwareWebCliProbe(entwareCmdClient(httpClient), baseURL, true)
	t.Logf("webcli/parse рабочих форм: %d", len(combos))
	for _, c := range combos {
		t.Logf("  - transport=%s tmpl=%q", c.transport, c.tmpl)
	}
}

// TestEntwareChange — настоящая смена пароля (требует ENTWARE_TEST_CHANGE=1).
func TestEntwareManualChange(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_CHANGE") != "1" {
		t.Skip("ENTWARE_TEST_CHANGE != 1")
	}
	peer := manualPeer(t)

	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	method, err := entwareChangePassword(httpClient, baseURL, routerSSHHost(peer.RouterDomain), peer.RouterPassword)
	if err != nil {
		t.Fatalf("смена пароля: %v", err)
	}
	t.Logf("смена пароля выполнена: %s", method)
}

func trimForLog(b []byte, n int) string {
	s := string(b)
	if len(s) > n {
		return s[:n] + fmt.Sprintf("…(%d байт всего)", len(b))
	}
	if s == "" {
		return "<пусто>"
	}
	return s
}

// TestEntwareManualShell — диагностика окружения роутера через RCI exec
// (один вход; запуск по ENTWARE_TEST_SHELL=1).
func TestEntwareManualShell(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_SHELL") != "1" {
		t.Skip("ENTWARE_TEST_SHELL != 1")
	}
	peer := manualPeer(t)
	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	script := `echo "A: etc=$([ -f /etc/passwd ] && echo y || echo n) optpw=$([ -f /opt/etc/passwd ] && echo y || echo n) optsh=$([ -f /opt/etc/shadow ] && echo y || echo n)"; eh=$(while IFS= read -r l; do case "$l" in root:*) h=${l#root:}; echo "${h%%:*}";; esac; done < /etc/passwd); oh=$(while IFS= read -r l; do case "$l" in root:*) h=${l#root:}; echo "${h%%:*}";; esac; done < /opt/etc/passwd 2>/dev/null); echo "B: same=$([ -n "$oh" ] && [ "$eh" = "$oh" ] && echo y || echo n) elen=${#eh} olen=${#oh} epfx=${eh:0:3} opfx=${oh:0:3}"; echo "C: optw=$({ echo x >/opt/.ncw && echo y && rm -f /opt/.ncw; } 2>/dev/null || echo n) db=$(echo /opt/sbin/dropbear* /opt/bin/dropbear*)"; echo END`

	out, ran := entwareExecShRCI(entwareCmdClient(httpClient), baseURL, script)
	t.Logf("ran=%v", ran)
	t.Logf("вывод:\n%s", out)
}
