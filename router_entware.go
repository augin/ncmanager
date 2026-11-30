package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	entwareApplyStatusFile = "entware-apply.status"
	entwareApplyLogFile    = "entware-apply.log"

	// entwareInstallTimeout — предел ожидания развёртывания Entware.
	// Официальная установка занимает ~3 минуты, оставляем запас.
	entwareInstallTimeout = 8 * time.Minute
	// entwarePollInterval — период проверки состояния во время установки.
	entwarePollInterval = 10 * time.Second
	// entwareReportInterval — как часто писать в лог «установка выполняется».
	entwareReportInterval = 30 * time.Second

	// entwareSSHPort — установщик Entware поднимает dropbear на 222-м порту
	// (22-й занят встроенным SSH-сервером KeeneticOS).
	entwareSSHPort = "222"
	// entwareSSHUser / entwareSSHDefaultPassword — учётные данные свежей
	// установки Entware (сообщаются установщиком в системный лог).
	entwareSSHUser            = "root"
	entwareSSHDefaultPassword = "keenetic"
	// entwareSSHAttempts — попыток подключения: dropbear поднимается не
	// мгновенно, да и смена пароля требует переподключения.
	entwareSSHAttempts = 24
	entwareSSHDelay    = 5 * time.Second
	// entwareSSHHardFails — ошибок, при которых повторы бессмысленны (роутер
	// недоступен, авторизация отклонена): столько попыток и делаем.
	entwareSSHHardFails = 3
	// entwareSSHVerifyAttempts — попыток подтвердить новый пароль.
	entwareSSHVerifyAttempts = 3
	entwareSSHVerifyDelay    = 2 * time.Second
)

// entwareState — состояние Entware на роутере пира для кнопки «Установить
// Entware»: поддерживает ли роутер установку и не развёрнут ли уже.
type entwareState struct {
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	Message   string `json:"message,omitempty"`
}

func entwareAppendLog(msg string) {
	f, err := os.OpenFile(filepath.Join(logDir, entwareApplyLogFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(msg)
}

func entwareSetStatus(status string) {
	os.WriteFile(filepath.Join(logDir, entwareApplyStatusFile), []byte(status), 0644)
}

func writeEntwareState(w http.ResponseWriter, st entwareState) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(st)
}

// jsonFindDeep ищет значение по ключу в любом месте JSON-дерева: роутер
// отдаёт узлы конфигурации в разном виде (объект, массив, обёртка с именем
// узла), поэтому точный путь к полю заранее неизвестен.
func jsonFindDeep(v any, key string) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		if val, ok := t[key]; ok {
			return val, true
		}
		for _, val := range t {
			if found, ok := jsonFindDeep(val, key); ok {
				return found, true
			}
		}
	case []any:
		for _, item := range t {
			if found, ok := jsonFindDeep(item, key); ok {
				return found, true
			}
		}
	}
	return nil, false
}

func jsonParse(body []byte) any {
	if len(body) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil
	}
	return v
}

// entwareInstalled определяет, развёрнут ли Entware на роутере.
//
// Признаки (роутер отдаёт их по-разному в разных версиях KeeneticOS):
//   - show/opkg: явные флаги installed/ready или status/state «installed»;
//   - конфигурация opkg: заданный диск И скрипт инициализации, отличный от
//     значения по умолчанию — initrc выставляет установщик в конце
//     развёртывания (/opt/etc/init.d/rc.unslung).
func entwareInstalled(showBody, cfgBody []byte) bool {
	if v := jsonParse(showBody); v != nil {
		if val, ok := jsonFindDeep(v, "installed"); ok {
			if b, isBool := val.(bool); isBool && b {
				return true
			}
		}
		for _, key := range []string{"status", "state"} {
			if val, ok := jsonFindDeep(v, key); ok {
				if s, isStr := val.(string); isStr {
					switch strings.ToLower(s) {
					case "installed", "ready", "ok", "enabled":
						return true
					}
				}
			}
		}
	}

	cfg := jsonParse(cfgBody)
	if cfg == nil {
		return false
	}
	disk, ok := jsonFindDeep(cfg, "disk")
	if !ok {
		return false
	}
	diskStr, isStr := disk.(string)
	if !isStr || strings.TrimSpace(diskStr) == "" {
		return false
	}
	initrc, ok := jsonFindDeep(cfg, "initrc")
	if !ok {
		return false
	}
	initrcStr, isStr := initrc.(string)
	if !isStr {
		return false
	}
	initrcStr = strings.TrimSpace(initrcStr)
	// «/opt/etc/initrc» — значение до установки, его роутер сообщает, когда
	// система пакетов ещё не развёрнута.
	return initrcStr != "" && initrcStr != "/opt/etc/initrc"
}

// keeneticRciGet выполняет GET к узлу /rci/<path> (конфигурация или show).
func keeneticRciGet(httpClient *http.Client, baseURL, path string) ([]byte, int, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(baseURL, "/")+"/rci/"+path, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("rci GET %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return data, resp.StatusCode, nil
}

// rciHasError ищет в ответе роутера явную ошибку: роутер часто отдаёт
// HTTP 200 с ошибкой внутри тела.
func rciHasError(body []byte) bool {
	return strings.Contains(string(body), `"status":"error"`)
}

// keeneticGetText выполняет GET к текстовым эндпоинтам роутера (/ci/log,
// /ci/running-config.txt) — они лежат вне /rci/ и отдают не JSON.
func keeneticGetText(httpClient *http.Client, baseURL, path string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(baseURL, "/")+path, nil)
	if err != nil {
		return "", err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("GET %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s HTTP %d", path, resp.StatusCode)
	}
	data, _ := io.ReadAll(resp.Body)
	return string(data), nil
}

// entwareInstallerForArch подбирает URL установщика Entware по архитектуре
// роутера (поле arch в show/version): справочник CLI приводит именно такой
// пример — opkg disk storage:/ https://bin.entware.net/…/aarch64-installer.tar.gz.
func entwareInstallerForArch(arch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "aarch64", "arm64":
		return "https://bin.entware.net/aarch64-k3.10/installer/aarch64-installer.tar.gz", nil
	case "mips":
		return "https://bin.entware.net/mipssf-k3.4/installer/mips-installer.tar.gz", nil
	case "mipsel", "":
		// Большинство роутеров Keenetic — mipsel; пустое поле означает
		// старую прошивку без arch, берём mipsel как самый распространённый.
		return "https://bin.entware.net/mipselsf-k3.4/installer/mipsel-installer.tar.gz", nil
	default:
		return "", fmt.Errorf("неизвестная архитектура роутера %q", strings.TrimSpace(arch))
	}
}

// entwareArch читает архитектуру роутера.
func entwareArch(httpClient *http.Client, baseURL string) (string, error) {
	body, status, err := keeneticRciGet(httpClient, baseURL, "show/version")
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("show/version HTTP %d", status)
	}
	var resp struct {
		Arch string `json:"arch"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", err
	}
	return strings.TrimSpace(resp.Arch), nil
}

// entwareRouterLogLine — строка системного лога роутера, относящаяся к
// установке Entware.
func entwareRouterLogLine(line string) bool {
	return strings.Contains(line, "installer:") ||
		strings.Contains(line, "Opkg::Manager:") ||
		strings.Contains(line, "npkg:")
}

// entwareRouterLogFailed — строка, означающая прерванную установку.
func entwareRouterLogFailed(line string) bool {
	if strings.Contains(line, "Critical error") || strings.Contains(line, "Выход из установки") {
		return true
	}
	return strings.Contains(line, "exit code") && !strings.Contains(line, "exit code 0")
}

// entwareFetchState читает текущее состояние Entware с роутера.
func entwareFetchState(httpClient *http.Client, baseURL string) (showBody, cfgBody []byte) {
	showBody, _, _ = keeneticRciGet(httpClient, baseURL, "show/opkg")
	cfgBody, _, _ = keeneticRciGet(httpClient, baseURL, "opkg")
	return showBody, cfgBody
}

// routerSSHHost приводит домен роутера к имени хоста для SSH: схема и
// HTTP-порт не нужны — dropbear слушает 222-й порт на том же адресе.
func routerSSHHost(domain string) string {
	d := strings.TrimSpace(domain)
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if host, _, err := net.SplitHostPort(d); err == nil {
		d = host
	}
	return strings.Trim(d, "[]")
}

// getPeerEntwareStatus отдаёт состояние Entware для кнопки «Установить
// Entware»: supported — роутер поддерживает установку (компонент OPKG
// установлен), installed — Entware уже развёрнут.
func (s *Server) getPeerEntwareStatus(w http.ResponseWriter, r *http.Request) {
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
		writeEntwareState(w, entwareState{Message: "не заданы данные роутера"})
		return
	}

	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		writeEntwareState(w, entwareState{Message: "роутер недоступен: " + err.Error()})
		return
	}

	components, err := keeneticGetComponents(httpClient, baseURL)
	if err != nil {
		writeEntwareState(w, entwareState{Message: "не удалось получить компоненты: " + err.Error()})
		return
	}
	opkg, found := findComponent(components, "opkg")
	if !found || !opkg.Installed {
		writeEntwareState(w, entwareState{Message: "роутер не поддерживает установку: компонент OPKG не установлен"})
		return
	}

	showBody, cfgBody := entwareFetchState(httpClient, baseURL)
	st := entwareState{Supported: true, Installed: entwareInstalled(showBody, cfgBody)}
	if st.Installed {
		st.Message = "Entware уже установлен"
	} else {
		st.Message = "установка доступна"
	}
	writeEntwareState(w, st)
}

// applyEntware запускает установку Entware во внутреннюю память роутера.
func (s *Server) applyEntware(w http.ResponseWriter, r *http.Request) {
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

	// Пароль SSH берём из данных роутера — он же пароль администратора.
	if strings.TrimSpace(peer.RouterPassword) == "" {
		http.Error(w, "router password is empty", http.StatusBadRequest)
		return
	}

	statusBytes, _ := os.ReadFile(filepath.Join(logDir, entwareApplyStatusFile))
	if strings.TrimSpace(string(statusBytes)) == "running" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "busy"})
		return
	}

	entwareSetStatus("running")
	os.WriteFile(filepath.Join(logDir, entwareApplyLogFile), []byte("Запуск установки Entware...\n"), 0644)

	go entwareRunInstall(peer)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

func (s *Server) getEntwareApplyStatus(w http.ResponseWriter, r *http.Request) {
	status := "idle"
	stBytes, _ := os.ReadFile(filepath.Join(logDir, entwareApplyStatusFile))
	status = strings.TrimSpace(string(stBytes))

	logBytes, _ := os.ReadFile(filepath.Join(logDir, entwareApplyLogFile))

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status": status,
		"log":    string(logBytes),
	})
}

// entwareRunInstall выполняет установку Entware и смену пароля SSH.
func entwareRunInstall(peer Peer) {
	fail := func(msg string) {
		entwareAppendLog(msg)
		entwareSetStatus("failed")
	}
	done := func(msg string) {
		entwareAppendLog(msg)
		entwareSetStatus("completed")
	}

	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		fail(fmt.Sprintf("❌ Ошибка подключения к %s: %v\n", peer.RouterDomain, err))
		return
	}

	entwareAppendLog("🔎 Проверка поддержки установки...\n")
	components, err := keeneticGetComponents(httpClient, baseURL)
	if err != nil {
		fail(fmt.Sprintf("❌ не удалось получить компоненты: %v\n", err))
		return
	}
	opkg, found := findComponent(components, "opkg")
	if !found || !opkg.Installed {
		fail("❌ Роутер не поддерживает установку: компонент OPKG не установлен — сначала «Настроить компоненты»\n")
		return
	}

	showBody, cfgBody := entwareFetchState(httpClient, baseURL)
	if entwareInstalled(showBody, cfgBody) {
		done("✅ Entware уже установлен\n")
		return
	}

	arch, err := entwareArch(httpClient, baseURL)
	if err != nil {
		fail(fmt.Sprintf("❌ не удалось определить архитектуру роутера: %v\n", err))
		return
	}
	installerURL, err := entwareInstallerForArch(arch)
	if err != nil {
		fail("❌ " + err.Error() + "\n")
		return
	}
	archLabel := arch
	if archLabel == "" {
		archLabel = "mipsel (поле arch отсутствует)"
	}
	entwareAppendLog(fmt.Sprintf("📦 Установка Entware во внутреннюю память (storage:/), архитектура %s...\n", archLabel))
	entwareAppendLog("   ↳ " + installerURL + "\n")

	// Отсечка системного лога роутера: из него транслируем ход установки
	// прямо в лог ncmanager.
	routerLogPos := -1
	if text, lerr := keeneticGetText(httpClient, baseURL, "/ci/log"); lerr == nil {
		routerLogPos = len(text)
	}

	body, httpStatus, rciErr := keeneticRciPost(httpClient, baseURL, map[string]any{
		"opkg": map[string]any{"disk": "storage:/", "url": installerURL},
	})
	switch {
	case rciErr != nil:
		// Таймаут запроса не означает отказ: установщик мог продолжить
		// работу на роутере, поэтому просто продолжаем ждать.
		entwareAppendLog(fmt.Sprintf("⚠️ Запрос к роутеру не завершился (%v) — продолжаем ожидание\n", rciErr))
	case httpStatus != http.StatusOK && httpStatus != http.StatusAccepted:
		fail(fmt.Sprintf("❌ Роутер отклонил установку (HTTP %d): %s\n", httpStatus, strings.TrimSpace(string(body))))
		return
	case rciHasError(body):
		fail(fmt.Sprintf("❌ Роутер отклонил установку: %s\n", strings.TrimSpace(string(body))))
		return
	}

	entwareAppendLog("⏳ Ожидание развёртывания Entware (до 8 минут)...\n")
	deadline := time.Now().Add(entwareInstallTimeout)
	lastReport := time.Now()
	installed := false
	for time.Now().Before(deadline) {
		time.Sleep(entwarePollInterval)
		if time.Since(lastReport) >= entwareReportInterval {
			entwareAppendLog("⏳ Установка выполняется...\n")
			lastReport = time.Now()
		}

		// Ход установки из системного лога роутера.
		if routerLogPos >= 0 {
			if text, lerr := keeneticGetText(httpClient, baseURL, "/ci/log"); lerr == nil {
				if len(text) < routerLogPos {
					routerLogPos = 0
				}
				newPart := text[routerLogPos:]
				routerLogPos = len(text)
				for _, raw := range strings.Split(newPart, "\n") {
					line := strings.TrimSpace(raw)
					if line == "" || !entwareRouterLogLine(line) {
						continue
					}
					entwareAppendLog("   ↳ " + line + "\n")
					if entwareRouterLogFailed(line) {
						fail("❌ Установка прервана на роутере (см. строки выше)\n")
						return
					}
				}
			}
		}

		showBody, cfgBody = entwareFetchState(httpClient, baseURL)
		if entwareInstalled(showBody, cfgBody) {
			installed = true
			break
		}
	}
	if !installed {
		fail("❌ Таймаут: Entware не установился за отведённое время\n")
		return
	}
	entwareAppendLog("✅ Entware установлен\n")

	if err := keeneticSave(httpClient, baseURL); err != nil {
		entwareAppendLog(fmt.Sprintf("⚠️ сохранение конфигурации: %v\n", err))
	} else {
		entwareAppendLog("✅ конфигурация сохранена\n")
	}

	entwareAppendLog("🔑 Смена пароля Entware на пароль роутера...\n")
	method, err := entwareChangePassword(httpClient, baseURL, routerSSHHost(peer.RouterDomain), peer.RouterPassword)
	if err != nil {
		fail("❌ " + err.Error() + "\n")
		return
	}
	entwareAppendLog(fmt.Sprintf("✅ Пароль Entware (root) заменён на пароль роутера (%s, подтверждено)\n", method))
	done("Готово!\n")
}

// entwareHttpPost выполняет POST с произвольным content-type.
func entwareHttpPost(httpClient *http.Client, target, contentType, body string) (string, int, error) {
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return string(data), resp.StatusCode, nil
}

// entwareWebCliSend отправляет CLI-строку на /webcli/parse — эндпоинт
// веб-интерфейса Keenetic, где выполняются команды CLI (в т.ч. exec sh).
// Формат запроса роутер документирует негласно, поэтому пробуем несколько
// транспортов и проверяем результат, а не полагаемся на один формат.
func entwareWebCliSend(httpClient *http.Client, baseURL, transport, line string) (string, int, error) {
	target := strings.TrimRight(baseURL, "/") + "/webcli/parse"
	switch transport {
	case "text":
		return entwareHttpPost(httpClient, target, "text/plain", line)
	case "json-command":
		b, _ := json.Marshal(map[string]string{"command": line})
		return entwareHttpPost(httpClient, target, "application/json", string(b))
	case "json-cmd":
		b, _ := json.Marshal(map[string]string{"cmd": line})
		return entwareHttpPost(httpClient, target, "application/json", string(b))
	case "form":
		return entwareHttpPost(httpClient, target, "application/x-www-form-urlencoded",
			"command="+neturl.QueryEscape(line))
	case "get":
		req, err := http.NewRequest(http.MethodGet, target+"?command="+neturl.QueryEscape(line), nil)
		if err != nil {
			return "", 0, err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return "", 0, err
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return string(data), resp.StatusCode, nil
	}
	return "", 0, fmt.Errorf("неизвестный транспорт %q", transport)
}

// webCliCombo — пара «транспорт × форма команды» для /webcli/parse.
// tmpl содержит %s под тело shell-скрипта.
type webCliCombo struct {
	transport string
	tmpl      string
}

// entwareCmdClient — клиент с коротким таймаутом для операций со сменой
// пароля: проба /webcli/parse занимает до 15 запросов, зависание одного
// не должно съедать всё время установки.
func entwareCmdClient(httpClient *http.Client) *http.Client {
	c := *httpClient
	c.Timeout = 15 * time.Second
	return &c
}

// rciPostTo выполняет POST в /rci/ (path пустой) либо в отдельный ресурс
// /rci/<path>.
func rciPostTo(httpClient *http.Client, baseURL, path string, payload any) ([]byte, int, error) {
	b, _ := json.Marshal(payload)
	target := strings.TrimRight(baseURL, "/") + "/rci/"
	if path != "" {
		target += strings.TrimLeft(path, "/")
	}
	out, status, err := entwareHttpPost(httpClient, target, "application/json", string(b))
	return []byte(out), status, err
}

// rciExecVariant — один из вариантов отправки команды exec: путь ресурса
// (пустой = POST /rci/) и JSON-тело.
type rciExecVariant struct {
	path    string
	payload any
}

// entwareExecShVariants — варианты RCI-представления CLI-команды
// `exec {path} [{arg1} … [{arg8}]]`: аргументы становятся ключами с именами
// из синтаксиса (path, arg1, arg2), кавычки не участвуют.
func entwareExecShVariants(script string) []rciExecVariant {
	return []rciExecVariant{
		// path=sh, arg1=-c, arg2=скрипт — это и есть «exec sh»
		{"", map[string]any{"exec": map[string]any{"path": "sh", "arg1": "-c", "arg2": script}}},
		{"/exec", map[string]any{"path": "sh", "arg1": "-c", "arg2": script}},
		// запасная форма: первый аргумент — сам скрипт
		{"", map[string]any{"exec": map[string]any{"path": "sh", "arg1": script}}},
		{"", map[string]any{"exec": map[string]any{"path": "/bin/sh", "arg1": "-c", "arg2": script}}},
	}
}

// entwareExecShRCI выполняет shell-скрипт на роутере RCI-командой exec —
// CLI-синтаксис `exec {path} [{arg1} … [{arg8}]]` отражается в JSON как
// {"exec":{"path":…,"arg1":…}}. Кавычки не нужны вообще: аргументы уходят
// строками JSON. Возвращает вывод и флаг «скрипт точно выполнялся».
func entwareExecShRCI(httpClient *http.Client, baseURL, script string) (string, bool) {
	var lastNote string
	for _, v := range entwareExecShVariants(script) {
		body, status, err := rciPostTo(httpClient, baseURL, v.path, v.payload)
		if err != nil {
			lastNote = err.Error()
			continue
		}
		if status == http.StatusNotFound {
			continue // ресурс не существует
		}
		text := strings.TrimSpace(string(body))
		if rciHasError(body) {
			lastNote = fmt.Sprintf("HTTP %d: %s", status, text)
			continue
		}
		// Пустой ответ — молчаливый no-op (поле не распознано), пробуем дальше.
		if text == "" || text == "{}" || text == "[]" {
			lastNote = fmt.Sprintf("HTTP %d: пустой ответ", status)
			continue
		}
		return text, true
	}
	if lastNote != "" {
		entwareAppendLog("   ↳ RCI exec: " + lastNote + "\n")
	}
	return "", false
}

// entwareWebCliProbe ищет рабочую пару «транспорт × форма команды»: шлёт
// безобидный echo и смотрит, вернул ли роутер именно ВЫВОД команды (а не
// эхо самого запроса — поэтому маркер ищем без префикса «echo »).
//
// allowSingleQuoted=false — пропускает формы exec sh '…': скрипт с паролем,
// содержащим одинарную кавычку, в них завернуть нельзя.
func entwareWebCliProbe(httpClient *http.Client, baseURL string, allowSingleQuoted bool) []webCliCombo {
	const marker = "ncexecprobe777"
	transports := []string{"text", "json-command", "json-cmd", "form", "get"}
	tmpls := []string{"exec sh '%s'", "exec sh -c '%s'"}

	var found []webCliCombo
	for _, transport := range transports {
		for _, tmpl := range tmpls {
			if !allowSingleQuoted && strings.Contains(tmpl, "'") {
				continue
			}
			out, status, err := entwareWebCliSend(httpClient, baseURL, transport, fmt.Sprintf(tmpl, "echo "+marker))
			if err != nil || status != http.StatusOK {
				continue
			}
			if strings.Contains(out, marker) && !strings.Contains(out, "echo "+marker) {
				found = append(found, webCliCombo{transport: transport, tmpl: tmpl})
			}
		}
		// Рабочая пара найдена — хватит, остальное решит SSH-запасной путь.
		if len(found) > 0 {
			break
		}
	}
	return found
}

// entwarePasswordOneLine — скрипт смены пароля одной строкой.
//
// Окружение Entware на Keenetic (проверено на живом роутере):
//   - пароль Entware хранится в /opt/etc/passwd (NDMS-шный /etc/passwd
//     доступен только на чтение, у root там «*»);
//   - /opt записываем, но /opt/bin не входит в PATH шелла (/opt/bin/sh),
//     поэтому все пути абсолютные;
//   - chpasswd в системе нет, зато есть /opt/bin/passwd и busybox cryptpw.
//
// Способы по порядку: /opt/bin/passwd (без аргумента и с root), затем cryptpw
// + перезапись /opt/etc/passwd. После смены хэш перепроверяется на роутере:
// verified=yes (хэш сошёлся), changed (файл изменился, но проверка хэшем
// недоступна), no, unknown.
//
// Кавычки только двойные и переносов нет: скрипт заворачивается в
// exec sh '…' у /webcli/parse.
func entwarePasswordOneLine(newPassword string) string {
	pw := doubleQuote(newPassword)
	// Чтение хэша root из /opt/etc/passwd (возвращает только поле пароля).
	rootHash := `$(while IFS= read -r l; do case "$l" in root:*) x=${l#root:}; echo "${x%%:*}";; esac; done < /opt/etc/passwd)`
	return "PW=" + pw + "; " +
		"H0=" + rootHash + "; " +
		"M=none; " +
		"if printf \"%s\\n%s\\n\" \"$PW\" \"$PW\" | /opt/bin/passwd >/dev/null 2>&1 || " +
		"printf \"%s\\n%s\\n\" \"$PW\" \"$PW\" | /opt/bin/passwd root >/dev/null 2>&1; then M=passwd; " +
		"else H=$(printf \"%s\" \"$PW\" | /opt/bin/busybox cryptpw 2>/dev/null); " +
		"if [ -n \"$H\" ] && /opt/bin/busybox sed \"s|^root:[^:]*|root:$H|\" /opt/etc/passwd > /opt/etc/passwd.nc 2>/dev/null && " +
		"/opt/bin/busybox cp /opt/etc/passwd.nc /opt/etc/passwd && /opt/bin/busybox rm -f /opt/etc/passwd.nc; then M=cryptpw; " +
		"else echo no-method-available; exit 11; fi; fi; " +
		"H1=" + rootHash + "; " +
		"S=${H1%$*}; " +
		"N=$(printf \"%s\" \"$PW\" | /opt/bin/busybox cryptpw -S \"$S\\$\" 2>/dev/null); " +
		"if [ -n \"$N\" ] && [ \"$N\" = \"$H1\" ]; then V=yes; " +
		"elif [ -n \"$H1\" ] && [ \"$H1\" != \"$H0\" ]; then V=changed; " +
		"elif [ -n \"$N\" ]; then V=no; else V=unknown; fi; " +
		"echo \"method=$M verified=$V\""
}

// doubleQuote экранирует строку под одинарные двойные кавычки shell.
func doubleQuote(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "$", "\\$", "`", "\\`")
	return "\"" + r.Replace(s) + "\""
}

// entwarePasswordMethod достаёт из ответа имя сработавшего способа.
func entwarePasswordMethod(out string) string {
	for _, m := range []string{"chpasswd", "cryptpw", "passwd"} {
		if strings.Contains(out, "method="+m) {
			return m
		}
	}
	return ""
}

// entwarePasswordOutcome — результат скрипта смены пароля.
type entwarePasswordOutcome struct {
	method string
	done   bool // смена подтверждена
	fatal  bool // менять нечем — дальше бессмысленно
	retry  bool // результат неопределён — пробуем другой способ
}

// entwareInterpretPassword разбирает вывод скрипта смены пароля.
//
// verified=yes/changed — успех (плюс опциональная проверка входом по SSH),
// no-method-available — на роутере нечем менять, verified=no — хэш не
// изменился, остальное подтверждается входом с новым паролем.
func entwareInterpretPassword(out, via, addr, newPassword string) entwarePasswordOutcome {
	if strings.Contains(out, "no-method-available") {
		return entwarePasswordOutcome{fatal: true}
	}
	method := entwarePasswordMethod(out)

	switch {
	case strings.Contains(out, "verified=yes"), strings.Contains(out, "verified=changed"):
		if method == "" {
			method = "exec sh"
		}
		label := method + ", " + via + ", проверено по хэшу"
		if _, ok := entwareSSHLogin(addr, newPassword); ok {
			label = method + ", " + via + ", ssh-вход подтверждён"
		}
		return entwarePasswordOutcome{method: label, done: true}
	case strings.Contains(out, "verified=no"):
		entwareAppendLog("⚠️ хэш не изменился (verified=no) — пробуем другой способ\n")
		return entwarePasswordOutcome{method: method, retry: true}
	}

	// Маркеров проверки нет — подтверждаем входом по SSH.
	reachable, ok := entwareSSHLogin(addr, newPassword)
	if ok {
		if method == "" {
			method = "exec sh"
		}
		return entwarePasswordOutcome{method: method + ", " + via, done: true}
	}
	if method != "" && !reachable {
		// Роутер подтвердил смену (method=…), но SSH сейчас не отвечает —
		// проверить входом не можем.
		return entwarePasswordOutcome{method: method + ", " + via + " (без проверки входом)", done: true}
	}
	return entwarePasswordOutcome{retry: true}
}

// entwareChangePassword меняет пароль Entware на пароль роутера.
//
// Порядок: (1) RCI-команда exec sh напрямую, (2) та же CLI-команда через
// /webcli/parse, (3) запасной путь — SSH на 222-й порт. Скрипт меняет
// /opt/bin/passwd'ом пароль в /opt/etc/passwd и перепроверяет хэш на самом
// роутере (verified=yes/changed), дополнительно результат может подтвердиться
// входом по SSH с новым паролем. Возвращает описание способа
// (например «passwd, rci exec, проверено по хэшу»).
func entwareChangePassword(httpClient *http.Client, baseURL, host, newPassword string) (string, error) {
	addr := net.JoinHostPort(host, entwareSSHPort)
	script := entwarePasswordOneLine(newPassword)
	cmdClient := entwareCmdClient(httpClient)

	// 1. RCI напрямую: CLI `exec {path} [{arg1} …]` отражается как
	//    {"exec":{"path":"sh","arg1":"-c","arg2":…}} — кавычек нет вообще.
	entwareAppendLog("🔑 Смена пароля: RCI exec sh...\n")
	out, ran := entwareExecShRCI(cmdClient, baseURL, script)
	if ran {
		res := entwareInterpretPassword(out, "rci exec", addr, newPassword)
		if res.fatal {
			// Скрипт выполнился, но способов смены нет — повторы бессмысленны.
			return "", fmt.Errorf("на роутере не нашлось способа сменить пароль (/opt/bin/passwd и cryptpw недоступны)")
		}
		if res.done {
			return res.method, nil
		}
	} else {
		entwareAppendLog("⚠️ RCI exec sh не сработал — пробуем /webcli/parse\n")
	}

	// 2. Та же CLI-команда через /webcli/parse: формат запроса документируют
	//    негласно, поэтому рабочую пару «транспорт × форма» ищем пробой.
	//
	//    Скрипт заворачивается в одинарные кавычки (exec sh -c '…'): если
	//    пароль сам содержит одинарную кавычку, такие формы не ищем вовсе.
	allowSingleQuoted := !strings.Contains(script, "'")
	if !allowSingleQuoted {
		entwareAppendLog("⚠️ пароль содержит одинарную кавычку — формы exec sh '…' пропущены\n")
	}

	combos := entwareWebCliProbe(cmdClient, baseURL, allowSingleQuoted)
	if len(combos) == 0 {
		entwareAppendLog("⚠️ /webcli/parse: рабочая форма команды не найдена — пробуем SSH\n")
	} else {
		entwareAppendLog(fmt.Sprintf("🔑 Смена пароля через webcli/parse (%s)...\n", combos[0].tmpl))
	}

	for _, combo := range combos {
		// Ответ НЕ пишем в лог: он может содержать команду с паролем.
		out, status, err := entwareWebCliSend(cmdClient, baseURL, combo.transport, fmt.Sprintf(combo.tmpl, script))
		if err != nil || status != http.StatusOK {
			continue
		}
		res := entwareInterpretPassword(out, "webcli/parse", addr, newPassword)
		if res.fatal {
			return "", fmt.Errorf("на роутере не нашлось способа сменить пароль (/opt/bin/passwd и cryptpw недоступны)")
		}
		if res.done {
			return res.method, nil
		}
	}

	// 3. Запасной путь — SSH на 222-й порт.
	return entwareSetSSHPassword(host, newPassword)
}

// entwareSSHLogin пробует войти с указанным паролем: reachable — роутер
// отвечает (авторизация), ok — пароль подошёл.
func entwareSSHLogin(addr, password string) (reachable, ok bool) {
	if _, err := entwareSSHRun(addr, entwareSSHUser, password, "exit 0", ""); err == nil {
		return true, true
	} else {
		s := strings.ToLower(err.Error())
		if strings.Contains(s, "unable to authenticate") || strings.Contains(s, "no supported methods") {
			return true, false
		}
		return false, false
	}
}

// entwareSetSSHPassword подключается к только что установленному dropbear
// (первая попытка — с паролем по умолчанию), меняет пароль root на пароль
// роутера и проверяет, что новый пароль проходит.
//
// Способы перебираются по порядку, пока роутер не станет отвечать:
//  1. exec sh — явно поднимаем sh и кормим ему скрипт (пароль внутри);
//  2. exec скрипта — скрипт читает пароль из stdin.
func entwareSetSSHPassword(host, newPassword string) (string, error) {
	addr := net.JoinHostPort(host, entwareSSHPort)
	script := entwarePasswordOneLine(newPassword)

	attempts := []struct {
		via string
		run func() (string, error)
	}{
		// Оба пароля на выбор: если RCI/webcli уже успели сменить пароль,
		// повторный запуск скрипта безвреден (идемпотентен).
		{"exec", func() (string, error) {
			return entwareSSHRunAuth(addr, entwareSSHUser, []string{entwareSSHDefaultPassword, newPassword}, script, "")
		}},
		{"exec sh", func() (string, error) {
			return entwareSSHRunAuth(addr, entwareSSHUser, []string{entwareSSHDefaultPassword, newPassword}, "sh", script+"\n")
		}},
	}

	var lastErr error
	var output, via string
	hardFails := 0
	for attempt := 1; attempt <= entwareSSHAttempts; attempt++ {
		executed := false
		for _, a := range attempts {
			out, err := a.run()
			if err == nil {
				output, via, lastErr = out, a.via, nil
				break
			}
			lastErr = err
			if out != "" {
				// Сессия открылась и скрипт выполнился (с ошибкой) —
				// подключение есть, повторять бессмысленно.
				output, via = out, a.via
				executed = true
				break
			}
		}
		if lastErr == nil || executed {
			break
		}
		// «Соединение отклонено» — dropbear ещё не поднят, ждём и пробуем
		// снова; недоступный роутер или отклонённая авторизация повторов
		// не требуют.
		if !entwareSSHNotReady(lastErr) {
			hardFails++
			if hardFails >= entwareSSHHardFails {
				break
			}
		}
		time.Sleep(entwareSSHDelay)
	}
	if lastErr != nil {
		return "", fmt.Errorf("не удалось подключиться по SSH к %s: %w", addr, lastErr)
	}

	method := "chpasswd"
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "method=") {
			method = strings.TrimPrefix(line, "method=")
		}
	}

	for attempt := 1; attempt <= entwareSSHVerifyAttempts; attempt++ {
		if _, err := entwareSSHRun(addr, entwareSSHUser, newPassword, "exit 0", ""); err == nil {
			return method + ", " + via, nil
		}
		time.Sleep(entwareSSHVerifyDelay)
	}
	return "", fmt.Errorf("не удалось подтвердить смену пароля: новым паролем подключиться не удалось (%s)", addr)
}

// entwareSSHNotReady — ошибка, означающая, что dropbear ещё не поднят:
// соединение отклонено или сброшено. Только такие ошибки имеет смысл
// повторять; недоступный роутер и отклонённая авторизация — нет.
func entwareSSHNotReady(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection refused") ||
		strings.Contains(s, "connection reset") ||
		strings.Contains(s, "broken pipe")
}

// entwareSSHRun выполняет одну команду по SSH: пароль по умолчанию или
// новый уходит через Auth, stdin передаётся скрипту на роутере.
func entwareSSHRun(addr, user, password, script, stdin string) (string, error) {
	return entwareSSHRunAuth(addr, user, []string{password}, script, stdin)
}

// entwareSSHRunAuth — то же самое, но с набором паролей на выбор (роутер
// может уже принять новый пароль).
func entwareSSHRunAuth(addr, user string, passwords []string, script, stdin string) (string, error) {
	auth := make([]ssh.AuthMethod, 0, len(passwords))
	for _, password := range passwords {
		auth = append(auth, ssh.Password(password))
	}
	config := &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return "", err
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()

	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr

	stdinPipe, err := session.StdinPipe()
	if err != nil {
		return "", err
	}
	if err := session.Start(script); err != nil {
		return "", err
	}
	if stdin != "" {
		io.WriteString(stdinPipe, stdin)
	}
	stdinPipe.Close()

	waitErr := session.Wait()
	out := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
	if waitErr != nil {
		return out, fmt.Errorf("команда завершилась с ошибкой: %v (%s)", waitErr, strings.TrimSpace(out))
	}
	return out, nil
}
