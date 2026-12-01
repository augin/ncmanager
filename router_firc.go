package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Установка firc (https://github.com/hoaxisr/firc) — Entware-пакет:
// подключаем репозиторий repo.hoaxisr.ru для архитектуры роутера и
// ставим пакет через opkg. Всё выполняется на роутере через RCI exec.
const (
	fircApplyStatusFile = "firc-apply.status"
	fircApplyLogFile    = "firc-apply.log"

	// fircStepTimeout — opkg update/install качают пакеты с зависимостями
	// (~10 МБ), даём запас.
	fircStepTimeout = 4 * time.Minute
)

type fircState struct {
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	Message   string `json:"message,omitempty"`
}

func fircAppendLog(msg string) {
	f, err := os.OpenFile(filepath.Join(logDir, fircApplyLogFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(msg)
}

func fircSetStatus(status string) {
	os.WriteFile(filepath.Join(logDir, fircApplyStatusFile), []byte(status), 0644)
}

// entwareOpkgTarget — цель opkg для репозиториев (та же градация семейств,
// что и у установщика Entware: aarch64-k3.10 / mips-k3.4 / mipsel-k3.4).
func entwareOpkgTarget(arch, hwID string) string {
	switch entwareInstallerForArch(arch, hwID) {
	case entwareInstallerAarch64:
		return "aarch64-k3.10"
	case entwareInstallerMips:
		return "mips-k3.4"
	default:
		return "mipsel-k3.4"
	}
}

// fircPresentOnDisk — установлен ли пакет firc: пакет кладёт init-скрипт
// S99firc и сам бинарник.
func fircPresentOnDisk(httpClient *http.Client, baseURL string) bool {
	script := `{ [ -e /opt/etc/init.d/S99firc ] || [ -x /opt/bin/firc ] || [ -x /opt/sbin/firc ]; } && echo FIRC_PRESENT`
	out, ran := entwareExecShRCI(httpClient, baseURL, script)
	return ran && strings.Contains(out, "FIRC_PRESENT")
}

// execMessage достаёт строки из ответа RCI exec: {"exec":{"message":[…]}}.
func execMessage(body []byte) string {
	v := jsonParse(body)
	if v == nil {
		return ""
	}
	node, ok := jsonFindDeep(v, "message")
	if !ok {
		return ""
	}
	if s, isStr := node.(string); isStr {
		return s
	}
	arr, ok := node.([]any)
	if !ok {
		return ""
	}
	var lines []string
	for _, item := range arr {
		if s, isStr := item.(string); isStr {
			t := strings.TrimSpace(s)
			// Пустые строки и служебный хвост обёртки RCI: он ломал// сравнение сентинела ("OK\nprocess terminated" != "OK").
			if t == "" || t == "process terminated" {
				continue
			}
			lines = append(lines, t)
		}
	}
	return strings.Join(lines, "\n")
}

// fircExec выполняет скрипт на роутере и возвращает его вывод. В отличие от
// entwareExecRCI ошибочный статус ответа не считается «не выполнился»:
// важен сам вывод (в нём RC=…), который opkg печатает и при неудаче.
func fircExec(httpClient *http.Client, baseURL, script string) string {
	for _, path := range []string{"sh", "/bin/sh"} {
		for _, v := range entwareExecVariants(path, script) {
			body, status, err := rciPostTo(httpClient, baseURL, v.path, v.payload)
			if err != nil || status == http.StatusNotFound {
				continue
			}
			if out := execMessage(body); out != "" {
				return out
			}
			if text := strings.TrimSpace(string(body)); text != "" && text != "{}" && text != "[]" {
				return text
			}
		}
	}
	return ""
}

// getPeerFircStatus — состояние firc для кнопки: поддерживается (Entware
// установлен) и не установлен ли уже.
func (s *Server) getPeerFircStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	peerID := ""
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) > 3 {
		peerID = parts[3]
	}
	if peerID == "" {
		http.Error(w, "peer id required", http.StatusBadRequest)
		return
	}

	peersCfg, _ := loadPeers()
	peer := findPeer(peersCfg.Peers, peerID)
	if peer == nil {
		http.Error(w, "peer not found", http.StatusNotFound)
		return
	}
	if !peer.HasRouterCreds() {
		writeFircState(w, fircState{Message: "не заданы данные роутера"})
		return
	}

	// Проверка идёт к роутеру — ограничиваем время ответа, чтобы браузер
	// (таймаут 180с) не ждал дольше разумного.
	done := make(chan fircState, 1)
	go func() { done <- probeFircState(peer) }()
	select {
	case st := <-done:
		writeFircState(w, st)
	case <-time.After(fircStatusTimeout):
		writeFircState(w, fircState{Message: fmt.Sprintf("роутер не ответил за %d сек — проверьте доступность", int(fircStatusTimeout.Seconds()))})
	}
}

// fircStatusTimeout — потолок времени ответа статуса firc.
const fircStatusTimeout = 150 * time.Second

func probeFircState(peer *Peer) fircState {
	var st fircState
	for attempt := 1; attempt <= probeAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(probeDelay)
		}
		st = probeFircStateOnce(peer)
		if !probeRetryable(st.Message) {
			return st
		}
	}
	return st
}

func probeFircStateOnce(peer *Peer) fircState {
	// Сессия переиспользуется между проверками (см. routerSession).
	httpClient, baseURL, err := routerSession(peer)
	if err != nil {
		return fircState{Message: "роутер недоступен: " + err.Error()}
	}
	if !entwarePresentOnDisk(httpClient, baseURL) {
		return fircState{Message: "Entware не установлен — сначала нажмите «Установить Entware»"}
	}
	st := fircState{Supported: true, Installed: fircPresentOnDisk(httpClient, baseURL)}
	if st.Installed {
		st.Message = "firc уже установлен"
	} else {
		st.Message = "установка доступна"
	}
	return st
}

func writeFircState(w http.ResponseWriter, st fircState) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(st)
}

// applyFirc запускает установку firc.
func (s *Server) applyFirc(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		PeerID string `json:"peerId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PeerID == "" {
		http.Error(w, "peerId required", http.StatusBadRequest)
		return
	}

	peersCfg, _ := loadPeers()
	peerPtr := findPeer(peersCfg.Peers, req.PeerID)
	if peerPtr == nil {
		http.Error(w, "peer not found", http.StatusNotFound)
		return
	}
	peer := *peerPtr
	if !peer.HasRouterCreds() {
		http.Error(w, "router credentials not configured for this peer", http.StatusBadRequest)
		return
	}

	statusBytes, _ := os.ReadFile(filepath.Join(logDir, fircApplyStatusFile))
	if strings.TrimSpace(string(statusBytes)) == "running" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "busy"})
		return
	}

	fircSetStatus("running")
	os.WriteFile(filepath.Join(logDir, fircApplyLogFile), []byte("Запуск установки firc...\n"), 0644)

	go fircRunInstall(peer)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

func (s *Server) getFircApplyStatus(w http.ResponseWriter, r *http.Request) {
	status := "idle"
	stBytes, _ := os.ReadFile(filepath.Join(logDir, fircApplyStatusFile))
	status = strings.TrimSpace(string(stBytes))

	logBytes, _ := os.ReadFile(filepath.Join(logDir, fircApplyLogFile))

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status": status,
		"log":    string(logBytes),
	})
}

// fircRepoScript — подключает репозиторий hoaxisr.
//
// Запись идёт в основной /opt/etc/opkg.conf через >>: каталога /opt/etc/opkg
// на чистом Entware может не быть (проверено на живом роутере — «can't
// create .../hoaxisr.conf: nonexistent directory»), а >> не затирает
// существующие источники. Строка не добавляется повторно, если уже есть
// ни в opkg.conf, ни в /opt/etc/opkg/*.conf.
func fircRepoScript(target string) string {
	return fmt.Sprintf(
		`export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin; export HOME=/opt; GW=/opt/bin/busybox; if $GW grep -qs repo.hoaxisr.ru /opt/etc/opkg.conf /opt/etc/opkg/*.conf; then echo "REPO=ok"; else echo "src/gz hoaxisr http://repo.hoaxisr.ru/%s" >> /opt/etc/opkg.conf && echo "REPO=added"; fi`,
		target)
}

// fircRunBackground запускает длинную команду на роутере в фоне и ждёт её
// завершения опросом sentinel-файла.
//
// RCI exec НЕ жидается завершения: ответ приходит почти сразу (часто с
// continued и без строк вывода — проверено на живом роутере), поэтому opkg
// выполняется в фоне (фоновые процессы переживают конец сессии — тоже
// проверено), а мы опрашиваем файл результата и читаем хвост лога.
// Возвращает состояние (OK/FAIL/RUNNING-по-таймауту) и вывод шага.
func fircRunBackground(httpClient *http.Client, baseURL, doneFile, logFile, body string, timeout time.Duration) (state, out string, err error) {
	// В RCI-exec PATH не содержит /opt/bin, и opkg не находит своих// инструментов (проверено: с полным PATH opkg update скачивает списки,
	// без него — «wget returned255»). HOME=/opt — второй параметр из той же
	// проверенной комбинации.
	start := fmt.Sprintf(`/opt/bin/busybox rm -f %s; ( export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin; export HOME=/opt; %s ) >/dev/null 2>&1 & echo STARTED`, doneFile, body)
	if started := fircExec(httpClient, baseURL, start); !strings.Contains(started, "STARTED") {
		return "", strings.TrimSpace(started), fmt.Errorf("роутер не принял запуск шага")
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(5 * time.Second)
		state = strings.TrimSpace(fircExec(httpClient, baseURL,
			fmt.Sprintf(`/opt/bin/busybox cat %s 2>/dev/null || echo RUNNING`, doneFile)))
		// Любой записанный сентинел (OK/FAIL/DONE/…) означает завершение.
		if state != "RUNNING" && state != "" {
			if state != "OK" && state != "FAIL" {
				fircAppendLog(fmt.Sprintf("⚠️ неожиданный сентинел %q\n", state))
			}
			out = fircExec(httpClient, baseURL, fmt.Sprintf(`/opt/bin/busybox tail -8 %s`, logFile))
			return state, out, nil
		}
	}
	out = fircExec(httpClient, baseURL, fmt.Sprintf(`/opt/bin/busybox tail -8 %s`, logFile))
	return "TIMEOUT", out, fmt.Errorf("шаг не завершился за %s", timeout)
}

// fircRunInstall ставит firc: репозиторий → opkg update → opkg install →
// проверка. Каждый шаг — отдельный RCI exec с выводом (RC=… в первой
// строке, хвост лога opkg ниже), чтобы уложиться в лимит ответа.
func fircRunInstall(peer Peer) {
	fail := func(msg string) {
		fircAppendLog(msg)
		fircSetStatus("failed")
	}
	done := func(msg string) {
		fircAppendLog(msg)
		fircSetStatus("completed")
	}

	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		fail(fmt.Sprintf("❌ Ошибка подключения к %s: %v\n", peer.RouterDomain, err))
		return
	}
	cmd := fircCmdClient(httpClient)

	fircAppendLog("🔎 Проверка: Entware установлен...\n")
	if !entwarePresentOnDisk(cmd, baseURL) {
		fail("❌ Entware не установлен — сначала нажмите «Установить Entware»\n")
		return
	}
	if fircPresentOnDisk(cmd, baseURL) {
		done("✅ firc уже установлен\n")
		return
	}

	arch, hwID, err := entwareVersionInfo(cmd, baseURL)
	if err != nil {
		fail(fmt.Sprintf("❌ не удалось определить архитектуру роутера: %v\n", err))
		return
	}
	target := entwareOpkgTarget(arch, hwID)
	fircAppendLog(fmt.Sprintf("📦 Установка firc, цель opkg: %s (arch=%q, %s)...\n", target, arch, hwID))
	fircAppendLog("   ↳ http://repo.hoaxisr.ru/" + target + "\n")

	// 1. Подключение репозитория (если ещё не подключён).
	out := fircExec(cmd, baseURL, fircRepoScript(target))
	fircAppendLog(indentFircLines("репозиторий", out))
	if !strings.Contains(out, "REPO=") {
		fail("❌ не удалось подключить репозиторий (см. строки выше)\n")
		return
	}

	// 2. opkg update (в фоне — см. fircRunBackground).
	fircAppendLog("⏳ opkg update: качаем списки пакетов (до 3 мин)...\n")
	state, out, err := fircRunBackground(cmd, baseURL, "/opt/var/firc-update.done", "/opt/var/firc-update.log",
		`[ -x /opt/bin/opkg ] || { echo "opkg not found" >/opt/var/firc-update.log; echo FAIL >/opt/var/firc-update.done; exit 127; }; /opt/bin/opkg update >/opt/var/firc-update.log 2>&1 && echo OK >/opt/var/firc-update.done || echo FAIL >/opt/var/firc-update.done`,
		3*time.Minute)
	fircAppendLog(indentFircLines("opkg update", out))
	if err != nil {
		fail("❌ opkg update: " + err.Error() + "\n")
		return
	}
	if state != "OK" {
		fail("❌ opkg update завершился с ошибкой (см. строки выше)\n")
		return
	}

	// 3. opkg install firc (в фоне — см. fircRunBackground); пакет сам
	// запускает демон.
	fircAppendLog("⏳ opkg install firc: качаем пакет и зависимости ~10 МБ (до 4 мин)...\n")
	state, out, err = fircRunBackground(cmd, baseURL, "/opt/var/firc-install.done", "/opt/var/firc-install.log",
		`[ -x /opt/bin/opkg ] || { echo "opkg not found" >/opt/var/firc-install.log; echo FAIL >/opt/var/firc-install.done; exit 127; }; /opt/bin/opkg install firc >/opt/var/firc-install.log 2>&1 && echo OK >/opt/var/firc-install.done || echo FAIL >/opt/var/firc-install.done`,
		4*time.Minute)
	fircAppendLog(indentFircLines("opkg install firc", out))
	if err != nil {
		fail("❌ opkg install firc: " + err.Error() + "\n")
		return
	}
	if state != "OK" {
		fail("❌ opkg install firc завершился с ошибкой (см. строки выше)\n")
		return
	}

	// 4. Проверка результата.
	fircAppendLog("🔎 Проверка установки...\n")
	if !fircPresentOnDisk(cmd, baseURL) {
		fail("❌ opkg отчитался об успехе, но файлы firc не найдены\n")
		return
	}
	fircAppendLog("✅ firc установлен и запущен (пакет запускает демон сам)\n")
	done("Готово!\n")
}

// fircCmdClient — клиент с длинным таймаутом: шаги opkg качают пакеты.
func fircCmdClient(httpClient *http.Client) *http.Client {
	c := *httpClient
	c.Timeout = fircStepTimeout
	return &c
}

// indentFircLines форматирует вывод шага для лога установки.
func indentFircLines(step, out string) string {
	if strings.TrimSpace(out) == "" {
		return fmt.Sprintf("⚠️ %s: пустой ответ роутера\n", step)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "   ↳ %s:\n", step)
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		fmt.Fprintf(&b, "   ↳ %s\n", line)
	}
	return b.String()
}
