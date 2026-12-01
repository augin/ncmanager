package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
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
	var peer *Peer
	for i := range cfg.Peers {
		if cfg.Peers[i].Name == name {
			peer = &cfg.Peers[i]
			break
		}
	}
	if peer == nil {
		t.Fatalf("пир %q не найден", name)
	}
	// ENTWARE_TEST_HOST переключает адрес (прямой IP, когда KeenDNS-релей
	// недоступен).
	if host := os.Getenv("ENTWARE_TEST_HOST"); host != "" {
		p := *peer
		p.RouterDomain = host
		return &p
	}
	return peer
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

	cfgBody, stateErr := entwareFetchState(httpClient, baseURL)
	t.Logf("entwareFetchState err=%v", stateErr)
	t.Logf("Entware установлен: %v", entwareInstalled(cfgBody))
	t.Logf("opkg cfg: %s", trimForLog(cfgBody, 300))

	arch, hwID, err := entwareVersionInfo(httpClient, baseURL)
	if err != nil {
		t.Logf("arch: ошибка %v", err)
	} else {
		url := entwareInstallerForArch(arch, hwID)
		t.Logf("arch=%q hw=%q installer=%v", arch, hwID, url)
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

	script := `for f in /opt/etc/init.d/rc.unslung /opt/bin/busybox /opt/bin/opkg /opt/bin/sh /opt/bin/passwd /opt/etc/init.d/doinstall; do if [ -x "$f" ]; then echo "$f=YES"; else echo "$f=NO"; fi; done; echo "initd=$(/opt/bin/busybox ls /opt/etc/init.d 2>&1 | /opt/bin/busybox tr "
" " ")"; echo END`

	out, ran := entwareExecShRCI(entwareCmdClient(httpClient), baseURL, script)
	t.Logf("ran=%v", ran)
	t.Logf("вывод:\n%s", out)
}

// TestEntwareManualStatus — вызывает обработчик статуса напрямую (без
// авторизации) и печатает то, что получит браузер, с замером времени.
func TestEntwareManualStatus(t *testing.T) {
	peer := manualPeer(t)
	req := httptest.NewRequest(http.MethodGet, "/peers/keenetic-entware-status/"+peer.ID, nil)
	rec := httptest.NewRecorder()

	start := time.Now()
	(&Server{}).getPeerEntwareStatus(rec, req)
	dur := time.Since(start)

	t.Logf("HTTP %d за %s", rec.Code, dur.Round(time.Millisecond))
	t.Logf("тело: %s", strings.TrimSpace(rec.Body.String()))
}

// TestEntwareManualOpkg — печатает сырые ответы роутера show/opkg и /rci/opkg
// и то, как их интерпретирует entwareInstalled (ENTWARE_TEST_OPKG=1).
func TestEntwareManualOpkg(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_OPKG") != "1" {
		t.Skip("ENTWARE_TEST_OPKG != 1")
	}
	peer := manualPeer(t)
	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	cfgBody, cfgStatus, cfgErr := keeneticRciGet(httpClient, baseURL, "opkg")
	t.Logf("opkg HTTP %d err=%v: %s", cfgStatus, cfgErr, trimForLog(cfgBody, 600))
	t.Logf("entwareInstalled = %v", entwareInstalled(cfgBody))

	_, stateErr := entwareFetchState(httpClient, baseURL)
	t.Logf("entwareFetchState err=%v", stateErr)

	for _, p := range []string{"show/media"} {
		b, st, e := keeneticRciGet(httpClient, baseURL, p)
		t.Logf("%s HTTP %d err=%v: %s", p, st, e, trimForLog(b, 400))
	}
}

// TestEntwareManualInspect — инспекция /opt после неудачной установки
// (ENTWARE_TEST_INSPECT=1): тип doinstall, байтовая порядка CPU, содержимое.
func TestEntwareManualInspect(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_INSPECT") != "1" {
		t.Skip("ENTWARE_TEST_INSPECT != 1")
	}
	peer := manualPeer(t)
	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	script := `echo "bb=$(/opt/bin/busybox echo ok 2>&1)"; ` +
		`echo "cpu=$(/opt/bin/busybox grep -m1 -i 'byte order' /proc/cpuinfo 2>&1)"; ` +
		`echo "uname=$(/opt/bin/busybox uname -m 2>&1)"; ` +
		`echo "initd=$(/opt/bin/busybox ls -la /opt/etc/init.d 2>&1 | /opt/bin/busybox tr '\n' ' ')"; ` +
		`echo "doinstall=$(/opt/bin/busybox head -c 90 /opt/etc/init.d/doinstall 2>&1 | /opt/bin/busybox tr '\n' '|')"; ` +
		`echo "install=$(/opt/bin/busybox ls -la /opt/install 2>&1 | /opt/bin/busybox tr '\n' ' ')"; ` +
		`echo "opt=$(/opt/bin/busybox ls /opt 2>&1 | /opt/bin/busybox tr '\n' ' ')"; echo END`

	out, ran := entwareExecShRCI(entwareCmdClient(httpClient), baseURL, script)
	t.Logf("ran=%v", ran)
	t.Logf("вывод:\n%s", out)
}

// TestEntwareManualAuthTo — проверка подключения к указанному в
// ENTWARE_TEST_HOST адресу (домен или прямой IP) с учётными данными пира.
func TestEntwareManualAuthTo(t *testing.T) {
	host := os.Getenv("ENTWARE_TEST_HOST")
	if host == "" {
		t.Skip("ENTWARE_TEST_HOST не задан")
	}
	peer := manualPeer(t)
	start := time.Now()
	client, baseURL, err := keeneticSetupClient(host, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение к %s: %v", host, err)
	}
	t.Logf("✅ подключено к %s за %s", baseURL, time.Since(start).Round(time.Millisecond))
	// Компоненты — та же проверка, что делает статус-эндпоинт.
	components, err := keeneticGetComponents(client, baseURL)
	if err != nil {
		t.Fatalf("компоненты: %v", err)
	}
	opkg, found := findComponent(components, "opkg")
	t.Logf("компонент opkg: найден=%v установлен=%v", found, opkg.Installed)
}

// TestEntwareManualPresent — прямая проверка entwarePresentOnDisk: что
// возвращает RCI exec для /bin/sh и сама проверка файлов (ENTWARE_TEST_PRESENT=1).
func TestEntwareManualPresent(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_PRESENT") != "1" {
		t.Skip("ENTWARE_TEST_PRESENT != 1")
	}
	peer := manualPeer(t)
	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	probe := `[ -x /opt/etc/init.d/rc.unslung ] && [ -x /opt/bin/busybox ] && echo ENTWARE_PRESENT`
	out1, ran1 := entwareExecRCI(httpClient, baseURL, "/bin/sh", probe)
	t.Logf("fs-проверка: ran=%v out=%s", ran1, trimForLog([]byte(out1), 400))

	out2, ran2 := entwareExecRCI(httpClient, baseURL, "/bin/sh", "echo BINSH_OK")
	t.Logf("echo через /bin/sh: ran=%v out=%s", ran2, trimForLog([]byte(out2), 300))

	out3, ran3 := entwareExecRCI(httpClient, baseURL, "sh", probe)
	t.Logf("fs-проверка через sh: ran=%v out=%s", ran3, trimForLog([]byte(out3), 400))

	t.Logf("entwarePresentOnDisk = %v", entwarePresentOnDisk(httpClient, baseURL))
}

// TestManualFircStatus — вызывает обработчик статуса firc напрямую
// (без авторизации) и печатает то, что получит браузер (ENTWARE_TEST_FIRC=1).
func TestManualFircStatus(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "1" {
		t.Skip("ENTWARE_TEST_FIRC != 1")
	}
	peer := manualPeer(t)
	req := httptest.NewRequest(http.MethodGet, "/peers/firc-status/"+peer.ID, nil)
	rec := httptest.NewRecorder()

	start := time.Now()
	(&Server{}).getPeerFircStatus(rec, req)
	dur := time.Since(start)

	t.Logf("HTTP %d за %s", rec.Code, dur.Round(time.Millisecond))
	t.Logf("тело: %s", strings.TrimSpace(rec.Body.String()))
}

// TestManualFircRepo — выполняет на роутере шаг подключения репозитория
// firc (ENTWARE_TEST_FIRC=repo) и печатает вывод.
func TestManualFircRepo(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "repo" {
		t.Skip("ENTWARE_TEST_FIRC != repo")
	}
	peer := manualPeer(t)
	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	arch, hwID, err := entwareVersionInfo(httpClient, baseURL)
	if err != nil {
		t.Fatalf("arch: %v", err)
	}
	target := entwareOpkgTarget(arch, hwID)
	out := fircExec(fircCmdClient(httpClient), baseURL, fircRepoScript(target))
	t.Logf("target=%s", target)
	t.Logf("вывод:\n%s", out)
	if !strings.Contains(out, "REPO=") {
		t.Fatalf("шаг репозитория не отработал")
	}
}

// TestManualFircNetDiag — env vs бинарь: wget и opkg update при обычном и
// при полном PATH (с /opt/bin) (ENTWARE_TEST_FIRC=net).
func TestManualFircNetDiag(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "net" {
		t.Skip("ENTWARE_TEST_FIRC != net")
	}
	peer := manualPeer(t)
	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	body := `W=/opt/bin/busybox; { ` +
		`$W wget -q -T5 -O /opt/var/nc-w1 http://127.0.0.1/ >/dev/null 2>&1; echo "wget_plain=$?"; ` +
		`PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin HOME=/opt $W wget -q -T5 -O /opt/var/nc-w2 http://127.0.0.1/ >/dev/null 2>&1; echo "wget_fullenv=$?"; ` +
		`/opt/bin/opkg update >/opt/var/nc-o1.log 2>&1; echo "opkg_plain=$?"; echo "o1=$($W cat /opt/var/nc-o1.log | $W tr "\n" "|")"; ` +
		`PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin HOME=/opt /opt/bin/opkg update >/opt/var/nc-o2.log 2>&1; echo "opkg_full=$?"; echo "o2=$($W cat /opt/var/nc-o2.log | $W tr "\n" "|")"; ` +
		`} >/opt/var/nc-net.log 2>&1; echo DONE >/opt/var/nc-net.done`

	state, out, err := fircRunBackground(fircCmdClient(httpClient), baseURL,
		"/opt/var/nc-net.done", "/opt/var/nc-net.log", body, 2*time.Minute)
	t.Logf("state=%s err=%v", state, err)
	t.Logf("вывод:\n%s", out)
}

// TestManualFircExecTiming — сколько RCI exec ждёт завершения команды и
// переживают ли фоновые процессы конец сессии (ENTWARE_TEST_FIRC=time).
func TestManualFircExecTiming(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "time" {
		t.Skip("ENTWARE_TEST_FIRC != time")
	}
	peer := manualPeer(t)
	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	cmd := fircCmdClient(httpClient)

	// 1) Лимит ожидания: маркеры через12с и +20с (sleep берём из busybox —
	// в PATH его нет).
	start := time.Now()
	out1 := fircExec(cmd, baseURL, `echo T0; /opt/bin/busybox sleep 12; echo T12; /opt/bin/busybox sleep 20; echo T32; echo RC=0`)
	t.Logf("тайминг (заняло %s):\n%s", time.Since(start).Round(time.Second), out1)

	// 2) Фоновый процесс: стартует и должен пережить конец сессии exec.
	out2 := fircExec(cmd, baseURL, `/opt/bin/busybox rm -f /opt/var/nc-bg.done; ( /opt/bin/busybox sleep 15; echo DONE >/opt/var/nc-bg.done ) >/dev/null 2>&1 & echo BG_STARTED`)
	t.Logf("фон: %s", out2)

	time.Sleep(22 * time.Second)
	out3 := fircExec(cmd, baseURL, `/opt/bin/busybox cat /opt/var/nc-bg.done 2>/dev/null || echo BG_MISSING`)
	t.Logf("фон через22с: %s", out3)
}

// TestManualFircUpdateLog — полный лог шага opkg update, сентинел и все
// источники из opkg.conf (ENTWARE_TEST_FIRC=updlog): нужно понять, почему
// opkg update вернул ненулевой код при успешно скачанных списках.
func TestManualFircUpdateLog(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "updlog" {
		t.Skip("ENTWARE_TEST_FIRC != updlog")
	}
	peer := manualPeer(t)
	// routerSession — тот же путь, что у кнопок: заодно проверяем// переиспользование сессии.
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	script := `W=/opt/bin/busybox; ` +
		`echo "done=$($W cat /opt/var/firc-update.done 2>&1)"; ` +
		`echo "log=$($W cat /opt/var/firc-update.log 2>&1 | $W tr "\n" "|")"; ` +
		`echo "conf=$($W cat /opt/etc/opkg.conf 2>&1 | $W tr "\n" "|")"`
	out := fircExec(client, baseURL, script)
	t.Logf("вывод:\n%s", out)
}

// TestManualBothStatus — одна сессия на две кнопки (переиспользование) и
// корректность сентинела шага (ENTWARE_TEST_FIRC=both).
func TestManualBothStatus(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "both" {
		t.Skip("ENTWARE_TEST_FIRC != both")
	}
	peer := manualPeer(t)

	start := time.Now()
	st1 := probeEntwareState(peer)
	t.Logf("entware за %s: supported=%v installed=%v msg=%q",
		time.Since(start).Round(time.Millisecond), st1.Supported, st1.Installed, st1.Message)

	start = time.Now()
	st2 := probeFircState(peer)
	t.Logf("firc   за %s: supported=%v installed=%v msg=%q",
		time.Since(start).Round(time.Millisecond), st2.Supported, st2.Installed, st2.Message)

	// Сентинел шага: быстрый фоновый запуск с записью OK.
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	state, out, err := fircRunBackground(client, baseURL,
		"/opt/var/nc-test.done", "/opt/var/nc-test.log",
		`echo "тест" >/opt/var/nc-test.log; echo OK >/opt/var/nc-test.done`, 60*time.Second)
	t.Logf("сентинел: state=%q err=%v out=%q", state, err, strings.TrimSpace(out))
	if state != "OK" {
		t.Errorf("сентинел = %q, want OK", state)
	}
}
