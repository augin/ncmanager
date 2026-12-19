package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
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

// TestManualFuiUpload — механизм загрузки файлов веб-панели Keenetic
// (страница «Внутреннее хранилище»): POST /rci/put {"filename","size"} →
// порт, затем POST /fui multipart (port + Filedata). Проверяем на живом
// роутере, что файл реально доехал (ENTWARE_TEST_FIRC=fui).
func TestManualFuiUpload(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "fui" {
		t.Skip("ENTWARE_TEST_FIRC != fui")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	content := "ncmanager fui upload test\n"
	// Путь в формате Keenetic FileSystem: <имяФС>:<путь>. "storage:" —
	// внутреннее хранилище (тот же префикс, что у установки Entware).
	remotePath := "storage:/nc-fui-test.txt"

	// Снимок ФС: где монтируется storage, что с /opt и есть ли firc.
	snap := fircExec(client, baseURL,
		`echo "== mount"; /opt/bin/busybox mount | /opt/bin/busybox head -20; echo "== /opt"; /opt/bin/busybox ls -ld /opt 2>&1; echo "== firc"; /opt/bin/busybox ls /opt/etc/firc 2>&1; /opt/bin/busybox pidof fircd 2>&1; echo SNAP_DONE`)
	t.Logf("снимок ФС:\n%s", snap)

	// 1. Инициализация загрузки.
	initBody, _ := json.Marshal(map[string]any{"filename": remotePath, "size": len(content)})
	req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/rci/put", bytes.NewReader(initBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("rci/put: %v", err)
	}
	initResp, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("rci/put: HTTP %d %s", resp.StatusCode, string(initResp))

	var portVal struct {
		Port struct {
			Port string `json:"port"`
		} `json:"port"`
	}
	if err := json.Unmarshal(initResp, &portVal); err != nil || portVal.Port.Port == "" {
		t.Fatalf("нет port.port в ответе rci/put")
	}

	// 2. Собственная заливка файла.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("port", portVal.Port.Port)
	fw, _ := mw.CreateFormFile("Filedata", filepath.Base(remotePath))
	fw.Write([]byte(content))
	mw.Close()

	req2, _ := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/fui", &buf)
	req2.Header.Set("Content-Type", mw.FormDataContentType())
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("fui: %v", err)
	}
	fuiResp, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	t.Logf("fui: HTTP %d %s", resp2.StatusCode, string(fuiResp))
	if resp2.StatusCode < 200 || resp2.StatusCode >= 300 {
		t.Fatalf("fui: не-2xx ответ")
	}

	// 3. continued-сессия: панель ждёт, пока GET /rci/put перестанет
	// отдавать "continued" — без этого файл, видимо, не финализируется.
	getURL := strings.TrimRight(baseURL, "/") + "/rci/put"
	for i := 0; i < 15; i++ {
		greq, _ := http.NewRequest(http.MethodGet, getURL, nil)
		gresp, err := client.Do(greq)
		if err != nil {
			t.Fatalf("GET rci/put: %v", err)
		}
		gbody, _ := io.ReadAll(gresp.Body)
		gresp.Body.Close()
		t.Logf("GET rci/put #%d: %s", i, strings.Join(strings.Fields(string(gbody)), " "))
		if !strings.Contains(string(gbody), "continued") {
			break
		}
		time.Sleep(time.Second)
	}

	// 4. Проверка на роутере: файл ищем по имени по всей ФС (путь загрузки
	// — "storage:/...", его реальное место на диске покажет find).
	found := ""
	for i := 0; i < 8; i++ {
		out := fircExec(client, baseURL,
			`/opt/bin/busybox find / -name 'nc-fui-test.txt' -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null | /opt/bin/busybox head -5; echo FIND_DONE`)
		t.Logf("поиск по FS (попытка %d): %s", i, strings.Join(strings.Fields(out), " "))
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "/") {
				found = line
			}
		}
		if found != "" {
			break
		}
		time.Sleep(time.Second)
	}
	if found == "" {
		t.Errorf("файл нигде не найден")
	} else {
		t.Logf("файл найден: %s", found)
		out := fircExec(client, baseURL, fmt.Sprintf(`/opt/bin/busybox cat %s 2>/dev/null`, found))
		if !strings.Contains(out, "fui upload test") {
			t.Errorf("содержимое не совпало: %q", out)
		}
		fircExec(client, baseURL, fmt.Sprintf(`/opt/bin/busybox rm -f %s`, found))
	}
}

// TestManualRouterIfaces — имена интерфейсов роутера из RCI (как их видит
// firc) и ядра. Read-only.
func TestManualRouterIfaces(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "ifaces2" {
		t.Skip("ENTWARE_TEST_FIRC != ifaces2")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	ifaces, err := keeneticGetInterfaces(client, baseURL)
	if err != nil {
		t.Fatalf("interfaces: %v", err)
	}
	for name, desc := range ifaces {
		t.Logf("RCI iface: %s (desc=%q)", name, desc)
	}
	out := fircExec(client, baseURL, `/opt/bin/busybox ls /sys/class/net | /opt/bin/busybox tr "\n" " "; echo; echo IF2_DONE`)
	t.Logf("kernel: %s", strings.TrimSpace(out))

	// Маппинг NDMS-имени в kernel-имя тем же запросом, что шлёт firc.
	for _, ndms := range []string{"Wireguard0", "Wireguard1"} {
		payload := map[string]any{"show": map[string]any{"interface": map[string]any{
			"name": ndms, "details": "yes", "system-name": "yes",
		}}}
		body, status, err := keeneticRciPost(client, baseURL, payload)
		if err != nil {
			t.Fatalf("system-name %s: %v", ndms, err)
		}
		t.Logf("system-name %s: HTTP %d %s", ndms, status, strings.Join(strings.Fields(string(body)), " "))
	}

	// Что в дампе /rci/ для Wireguard0.
	ifacesDump, err := keeneticGetInterfaces(client, baseURL)
	if err != nil {
		t.Fatalf("dump: %v", err)
	}
	for name, desc := range ifacesDump {
		if strings.HasPrefix(name, "Wireguard") {
			t.Logf("dump iface: %s desc=%q", name, desc)
		}
	}
}

// TestManualFircImport — полный импорт маршрутов «DNS маршрутизации» в firc
// на живом роутере: groups.yaml → заливка → перезапуск → проверка
// (ENTWARE_TEST_FIRC=import). Текущий groups.yaml сохраняется в .bak.
func TestManualFircImport(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "import" {
		t.Skip("ENTWARE_TEST_FIRC != import")
	}
	peer := *manualPeer(t)

	fircImportSetStatus("running")
	os.WriteFile(filepath.Join(logDir, fircImportLogFile),
		[]byte("Запуск импорта (ручной тест)...\n"), 0644)
	fircRunImportRoutes(peer)

	stBytes, _ := os.ReadFile(filepath.Join(logDir, fircImportStatusFile))
	logBytes, _ := os.ReadFile(filepath.Join(logDir, fircImportLogFile))
	t.Logf("статус: %s\nжурнал:\n%s", strings.TrimSpace(string(stBytes)), string(logBytes))
	if strings.TrimSpace(string(stBytes)) != "completed" {
		t.Errorf("импорт не завершился")
	}
}

// TestManualFircVerify — проверка результата импорта: размер groups.yaml,
// начало файла, uptime демона (реально ли перезапустился) и check S99firc.
func TestManualFircVerify(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "verify" {
		t.Skip("ENTWARE_TEST_FIRC != verify")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	run := func(script string) string {
		for i := 0; i < 5; i++ {
			out := fircExec(client, baseURL, script)
			if strings.Contains(out, "STEP_DONE") {
				return out
			}
			time.Sleep(time.Second)
		}
		return "нет вывода"
	}

	t.Logf("демон:\n%s", run(
		`/opt/bin/busybox pidof fircd; /opt/bin/busybox cat /proc/uptime; echo STEP_DONE`))
	t.Logf("рестарт-лог:\n%s", run(
		`/opt/bin/busybox cat /opt/var/firc-restart.done 2>&1; echo STEP_DONE`))
	t.Logf("рестарт-лог (tail):\n%s", run(
		`/opt/bin/busybox tail -3 /opt/var/firc-restart.log 2>&1; echo STEP_DONE`))
	// Старт демона: mtime /proc/<pid> — момент запуска процесса. Если он
	// свежий (минуты, а не сутки) — перезапуск реально прошёл.
	t.Logf("старт демона:\n%s", run(
		`P=$(/opt/bin/busybox pidof fircd | /opt/bin/busybox cut -d" " -f1); /opt/bin/busybox ls -ld /proc/$P 2>&1; /opt/bin/busybox date; echo STEP_DONE`))
	t.Logf("размеры:\n%s", run(
		`/opt/bin/busybox wc -c /opt/etc/firc/groups.yaml /opt/etc/firc/groups.yaml.bak 2>&1; echo STEP_DONE`))
}

// TestManualBusyboxBase64 — есть ли base64 в busybox (нужен запасному
// пути записи файла). Read-only.
func TestManualBusyboxBase64(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "b64" {
		t.Skip("ENTWARE_TEST_FIRC != b64")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	out := fircExec(client, baseURL,
		`echo -n 'dGVzdA==' | /opt/bin/busybox base64 -d; echo; /opt/bin/busybox base64 --help 2>&1 | /opt/bin/busybox head -1; echo B64_DONE`)
	t.Logf("base64: %s", strings.TrimSpace(out))
	if !strings.Contains(out, "test") {
		t.Errorf("busybox base64 не работает")
	}
}

// TestManualFircStorageMap — карта хранилищ роутера: куда указывает
// storage:, где лежит /opt и groups.yaml. Read-only (ENTWARE_TEST_FIRC=map).
func TestManualFircStorageMap(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "map" {
		t.Skip("ENTWARE_TEST_FIRC != map")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	run := func(script string) string {
		for i := 0; i < 5; i++ {
			out := fircExec(client, baseURL, script)
			if strings.Contains(out, "MAP_DONE") {
				return out
			}
			time.Sleep(time.Second)
		}
		return "нет вывода"
	}
	// Монтирования: где какие ФС, включая флешку Entware.
	t.Logf("mounts:\n%s", run(
		`/opt/bin/busybox mount | /opt/bin/busybox grep -E "opt|storage|sd|usb|mmc|mnt" ; echo MAP_DONE`))
	// /opt: симлинк или каталог, куда ведёт.
	t.Logf("opt:\n%s", run(
		`/opt/bin/busybox ls -ld /opt /opt/etc /opt/etc/firc 2>&1; echo MAP_DONE`))
	// Группы: текущий и есть ли бэкап после неудачного импорта.
	t.Logf("groups.yaml:\n%s", run(
		`/opt/bin/busybox wc -c /opt/etc/firc/groups.yaml* 2>&1; /opt/bin/busybox head -3 /opt/etc/firc/groups.yaml 2>&1; echo MAP_DONE`))
	// Временные файлы прошлых попыток (если fui что-то писал).
	t.Logf("tmp:\n%s", run(
		`/opt/bin/busybox ls -la /opt/ /opt/var/ 2>&1 | /opt/bin/busybox grep -E "nc-firc|groups|^total|:$" | /opt/bin/busybox head -12; echo MAP_DONE`))
}

// TestManualFircPlace — проверка размещения: заливка fui в КОРНЕ storage: и
// поиск файла на диске (ENTWARE_TEST_FIRC=place).
func TestManualFircPlace(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "place" {
		t.Skip("ENTWARE_TEST_FIRC != place")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	content := []byte("placement test\n")
	fsPath := fmt.Sprintf("storage:/nc-place-%d.tmp", time.Now().UnixNano())
	if err := fircUploadFile(client, baseURL, fsPath, content); err != nil {
		t.Fatalf("заливка в корень storage:: %v", err)
	}
	t.Logf("заливка в %s — ок", fsPath)

	name := fsPath[strings.LastIndex(fsPath, "/")+1:]
	// Где лежит: кандидаты + find.
	out := fircExec(client, baseURL, fmt.Sprintf(
		`P=""; for d in /storage /opt /mnt /tmp/mnt/*; do [ -f "$d/%s" ] && P="$d/%s" && break; done; `+
			`[ -z "$P" ] && P=$(/opt/bin/busybox find / -name '%s' 2>/dev/null | /opt/bin/busybox head -1); `+
			`echo "FOUND=$P"; echo PLACE_DONE`, name, name, name))
	t.Logf("поиск:\n%s", out)

	// Уборка в обоих местах.
	fircExec(client, baseURL, fmt.Sprintf(
		`/opt/bin/busybox rm -f /storage/%s /opt/%s; echo CLEANED`, name, name))
	if !strings.Contains(out, "FOUND=/") || strings.Contains(out, "FOUND=\n") {
		t.Errorf("файл не найден после заливки в корень storage:")
	}
}

// TestManualFircDiskUpload — читает disk из узла opkg и пробует заливку fui
// в это хранилище (ENTWARE_TEST_FIRC=disk): подтверждение, что prefix из
// disk указывает на /opt.
func TestManualFircDiskUpload(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_FIRC") != "disk" {
		t.Skip("ENTWARE_TEST_FIRC != disk")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	// 1. Хранилище Entware — те же данные, что при проверке установки.
	cfgBody, err := entwareFetchState(client, baseURL)
	if err != nil {
		t.Fatalf("opkg state: %v", err)
	}
	disk := cfgField(jsonParse(cfgBody), "disk", "disk")
	t.Logf("узел opkg: %s", strings.Join(strings.Fields(string(cfgBody)), " "))
	t.Logf("disk = %q", disk)
	if disk == "" {
		t.Fatalf("disk пуст")
	}

	// 2. Заливка тестового файла в это хранилище.
	name := fmt.Sprintf("nc-disk-%d.tmp", time.Now().UnixNano())
	fsPath := disk
	if !strings.HasSuffix(fsPath, "/") {
		fsPath += "/"
	}
	fsPath += name
	if err := fircUploadFile(client, baseURL, fsPath, []byte("disk upload test\n")); err != nil {
		t.Fatalf("заливка в %s: %v", fsPath, err)
	}
	t.Logf("заливка в %s — ок", fsPath)

	// 3. Где лёг файл: /opt — это корень хранилища Entware.
	out := fircExec(client, baseURL, fmt.Sprintf(
		`if [ -f /opt/%s ]; then echo AT=/opt/%s; else P=$(/opt/bin/busybox find /storage /opt /mnt -name '%s' 2>/dev/null | /opt/bin/busybox head -1); echo "AT=$P"; fi; echo DISK_DONE`,
		name, name, name))
	t.Logf("поиск:\n%s", out)
	fircExec(client, baseURL, fmt.Sprintf(`/opt/bin/busybox rm -f /opt/%s /storage/%s; echo CLEANED`, name, name))
	if !strings.Contains(out, "AT=/opt/") {
		t.Errorf("файл не лёг в /opt — prefix %q не указывает на хранилище Entware", disk)
	}
}

// TestManualFircStateOnly — только проверка состояния firc для пира (то,
// что делает кнопка «Установить firc»): read-only, без изменений.
func TestManualFircStateOnly(t *testing.T) {
	peer := manualPeer(t)
	st := probeFircState(peer)
	t.Logf("state: supported=%v installed=%v message=%q", st.Supported, st.Installed, st.Message)
	if !st.Supported {
		t.Logf("кнопка будет неактивна: %q", st.Message)
	}
}

// TestManualEntwareDiag — почему проверка Entware отрицает очевидное:
// конфиг узла opkg, наличие файлов /opt и вывод самой проверки.
func TestManualEntwareDiag(t *testing.T) {
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	// 1. Конфиг opkg — что видит проверка установки.
	if cfgBody, err := entwareFetchState(client, baseURL); err != nil {
		t.Logf("opkg state: ошибка %v", err)
	} else {
		t.Logf("узел opkg: %s", strings.Join(strings.Fields(string(cfgBody)), " "))
		t.Logf("disk=%q initrc=%q", cfgField(jsonParse(cfgBody), "disk", "disk"), cfgField(jsonParse(cfgBody), "initrc", "path"))
	}

	// 2. Сама проверка файлов — с полным выводом.
	script := `[ -x /opt/etc/init.d/rc.unslung ] && [ -x /opt/bin/busybox ] && echo ENTWARE_PRESENT`
	out, ran := entwareExecRCI(client, baseURL, "/bin/sh", script)
	t.Logf("entwarePresentOnDisk: ran=%v out=%q", ran, out)

	// 3. Что реально лежит в /opt (детально).
	run := func(script string) string {
		for i := 0; i < 5; i++ {
			out := fircExec(client, baseURL, script)
			if strings.Contains(out, "DIAG_DONE") {
				return out
			}
			time.Sleep(time.Second)
		}
		return "нет вывода"
	}
	t.Logf("файлы:\n%s", run(
		`/opt/bin/busybox ls -l /opt/etc/init.d/rc.unslung /opt/bin/busybox 2>&1; `+
			`/opt/bin/busybox test -x /opt/etc/init.d/rc.unslung && echo "rc.unslung: X-OK" || echo "rc.unslung: NOT-X"; `+
			`/opt/bin/busybox test -x /opt/bin/busybox && echo "busybox: X-OK" || echo "busybox: NOT-X"; `+
			`echo DIAG_DONE`))
}

// rawExec — произвольный RCI exec без обёртки sh (path + аргументы).
func rawExec(client *http.Client, baseURL, path string, args ...string) string {
	exec := map[string]any{"path": path}
	for i, a := range args {
		exec[fmt.Sprintf("arg%d", i+1)] = a
	}
	body, status, err := rciPostTo(client, baseURL, "", map[string]any{"exec": exec})
	if err != nil {
		return fmt.Sprintf("ошибка: %v", err)
	}
	if status != http.StatusOK {
		return fmt.Sprintf("HTTP %d: %s", status, responseSnippet(body))
	}
	if msg := execMessage(body); msg != "" {
		return msg
	}
	return responseSnippet(body)
}

// TestManualExecProbe — какие exec-пути работают на роутере: сами программы,
// разные шеллы, существование /opt/bin/sh. Read-only.
func TestManualExecProbe(t *testing.T) {
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}

	probes := []struct {
		label string
		path  string
		args  []string
	}{
		{"ls /bin/sh", "/bin/ls", []string{"-la", "/bin/sh"}},
		{"ls /opt/bin/sh", "/bin/ls", []string{"-la", "/opt/bin/sh"}},
		{"ls /opt/bin", "/bin/ls", []string{"-la", "/opt/bin"}},
		{"ls /opt/etc/init.d", "/bin/ls", []string{"-la", "/opt/etc/init.d"}},
		{"busybox echo", "/bin/busybox", []string{"echo", "BB_OK"}},
		{"opt-busybox echo", "/opt/bin/busybox", []string{"echo", "OPTBB_OK"}},
		{"sh -c echo", "/bin/sh", []string{"-c", "echo SH_OK"}},
		{"bare sh", "sh", []string{"-c", "echo BARE_OK"}},
		{"opt sh -c", "/opt/bin/sh", []string{"-c", "echo OPTSH_OK"}},
	}
	for _, p := range probes {
		out := strings.TrimSpace(rawExec(client, baseURL, p.path, p.args...))
		out = strings.Join(strings.Fields(out), " ")
		if len(out) > 160 {
			out = out[:160] + "…"
		}
		t.Logf("%-18s → %s", p.label, out)
	}
}

// TestManualComponentsList — список компонентов роутера: id, RU-описание,
// установлен ли. Нужен, чтобы подобрать идентификаторы для кнопки
// «Настроить компоненты». Read-only.
func TestManualComponentsList(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_COMPONENTS") != "1" {
		t.Skip("ENTWARE_TEST_COMPONENTS != 1")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	body, _, err := keeneticRciPost(client, baseURL, map[string]any{
		"components": map[string]any{"list": map[string]any{}},
	})
	if err != nil {
		t.Fatalf("components list: %v", err)
	}
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("parse: %v", err)
	}
	comps, _ := resp["components"].(map[string]any)
	list, _ := comps["list"].(map[string]any)
	dict, _ := list["component"].(map[string]any)
	if dict == nil {
		t.Fatalf("нет component в ответе: %s", responseSnippet(body))
	}
	keys := make([]string, 0, len(dict))
	for k := range dict {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, name := range keys {
		m, _ := dict[name].(map[string]any)
		if m == nil {
			continue
		}
		ru := ""
		if d, ok := m["description"].(map[string]any); ok {
			for _, lang := range []string{"RU", "EN"} {
				if s, ok := d[lang].(string); ok && s != "" {
					ru = s
					break
				}
			}
		}
		inst := ""
		for _, k := range []string{"installed", "state", "status"} {
			if v, ok := m[k]; ok {
				inst = fmt.Sprintf("%v", v)
				break
			}
		}
		t.Logf("%-24s installed=%-6s %s", name, inst, ru)
	}

	// План установки кнопки «Настроить компоненты» — read-only.
	compInfos, err := keeneticGetComponents(client, baseURL)
	if err != nil {
		t.Fatalf("components: %v", err)
	}
	toInstall, msgs := planComponents(compInfos)
	for _, m := range msgs {
		t.Logf("план: %s", m)
	}
	t.Logf("план: к установке: %v", toInstall)
}

// TestManualComponentsApply — реальный прогон кнопки «Настроить
// компоненты» (ENTWARE_TEST_COMPONENTS=apply): план, пакетная установка,
// ожидание перезагрузки роутера и проверка. Роутер перезагружается!
func TestManualComponentsApply(t *testing.T) {
	if os.Getenv("ENTWARE_TEST_COMPONENTS") != "apply" {
		t.Skip("ENTWARE_TEST_COMPONENTS != apply")
	}
	peer := manualPeer(t)
	client, baseURL, err := routerSession(peer)
	if err != nil {
		t.Fatalf("подключение: %v", err)
	}
	res := configureRouterComponents(client, baseURL, peer, "", "", 0, "")
	t.Logf("status=%s", res.Status)
	for _, m := range res.Messages {
		t.Logf("%s", m)
	}
	if res.Status != "ok" {
		t.Fatalf("настройка компонентов не удалась")
	}
}

// TestManualRouterAuth — ручная проверка входа на роутер (ENTWARE_TEST_PEER):
// печатает результат авторизации и версию прошивки. Read-only.
func TestManualRouterAuth(t *testing.T) {
	peer := manualPeer(t)
	t.Logf("пир: %s, домен: %s, логин: %s", peer.Name, peer.RouterDomain, peer.RouterLogin)
	client, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		t.Fatalf("авторизация не удалась: %v", err)
	}
	t.Logf("авторизация OK: %s", baseURL)
	body, status, err := keeneticRciGet(client, baseURL, "show/version")
	if err != nil {
		t.Logf("show/version: %v", err)
		return
	}
	t.Logf("show/version HTTP %d: %s", status, responseSnippet(body))
}
