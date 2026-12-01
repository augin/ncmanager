package main

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Импорт правил со страницы «DNS маршрутизация» в firc: из маршрутов
// генерируется groups.yaml и заливается на роутер механизмом загрузки файлов
// веб-панели Keenetic (POST /rci/put + POST /fui — тот же путь, что у
// страницы «Внутреннее хранилище») в хранилище Entware: его имя берётся из
// значения disk узла opkg (storage:/, OPKG:/, … — корень хранилища всегда
// /opt). Затем демон перезапускается: /opt/etc/init.d/S99firc restart.
// Если заливка не удалась — файл пишется через RCI exec (base64-чанки).
const (
	fircImportStatusFile = "firc-import.status"
	fircImportLogFile    = "firc-import.log"

	// fircGroupsPosixPath — POSIX-путь groups.yaml на роутере (корень
	// хранилища Entware — /opt, независимо от того, где оно смонтировано).
	fircGroupsPosixPath = "/opt/etc/firc/groups.yaml"

	// fircConfigVersion — версия формата groups.yaml (как в примере пакета).
	fircConfigVersion = "0.7.0"

	// fircRestartTimeout — stop+start демона ждут готовности до 60 с.
	fircRestartTimeout = 2 * time.Minute
)

func fircImportAppendLog(msg string) {
	f, err := os.OpenFile(filepath.Join(logDir, fircImportLogFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(msg)
}

func fircImportSetStatus(status string) {
	os.WriteFile(filepath.Join(logDir, fircImportStatusFile), []byte(status), 0644)
}

// fircAnyRunning — занята ли сейчас какая-либо firc-задача (установка или
// импорт): они не должны идти параллельно.
func fircAnyRunning() bool {
	for _, name := range []string{fircApplyStatusFile, fircImportStatusFile} {
		b, _ := os.ReadFile(filepath.Join(logDir, name))
		if strings.TrimSpace(string(b)) == "running" {
			return true
		}
	}
	return false
}

// fircRule — правило группы firc.
type fircRule struct {
	Type  string
	Value string
}

// fircYAMLQuote — одинарные кавычки YAML: кавычка внутри удваивается.
// Так безопасно любое имя маршрута (кириллица, двоеточия, решётки).
func fircYAMLQuote(s string) string {
	return "'" + strings.ReplaceAll(strings.TrimSpace(s), "'", "''") + "'"
}

// fircShortID — стабильный 8-символьный hex-id (как у firc: id правил и
// групп — ровно 8 hex-символов). Одинаковые правила при повторном импорте
// получают те же id. Коллизии в рамках файла не допускаются.
func fircShortID(seed string, used map[string]bool) string {
	for i := 0; ; i++ {
		s := seed
		if i > 0 {
			s = fmt.Sprintf("%s#%d", seed, i)
		}
		sum := md5.Sum([]byte(s))
		id := hex.EncodeToString(sum[:4])
		if !used[id] {
			used[id] = true
			return id
		}
	}
}

// buildFircGroupsYAML собирает groups.yaml из маршрутов «DNS маршрутизации»:
// маршрут → группа, домен → правило namespace (домен и поддомены — как
// fqdn-группы Keenetic), подсеть → subnet/subnet6. Возвращает файл и
// количество групп и правил для журнала.
func buildFircGroupsYAML(routes []DnsRoute, iface string) (string, int, int) {
	used := map[string]bool{}
	var b strings.Builder
	fmt.Fprintf(&b, "# Сгенерировано ncmanager из маршрутов «DNS маршрутизации».\n")
	fmt.Fprintf(&b, "# firc переписывает этот файл при сохранении в своём веб-интерфейсе.\n")
	fmt.Fprintf(&b, "configVersion: %s\n", fircConfigVersion)
	b.WriteString("groups:\n")

	groups, rules := 0, 0
	for i, route := range routes {
		seed := fmt.Sprintf("route:%s:%s:%d", route.ID, route.Name, i)
		items := make([]fircRule, 0, len(route.Domains)+len(route.Subnets))
		for _, domain := range route.Domains {
			domain = strings.ToLower(strings.TrimSpace(domain))
			if domain == "" {
				continue
			}
			items = append(items, fircRule{Type: "namespace", Value: domain})
		}
		for _, subnet := range route.Subnets {
			subnet = strings.TrimSpace(subnet)
			if subnet == "" {
				continue
			}
			typ := "subnet"
			if strings.Contains(subnet, ":") {
				typ = "subnet6"
			}
			items = append(items, fircRule{Type: typ, Value: subnet})
		}
		if len(items) == 0 {
			continue // группе нечего маршрутизировать
		}

		groups++
		rules += len(items)
		fmt.Fprintf(&b, "  - id: %s\n", fircYAMLQuote(fircShortID(seed, used)))
		fmt.Fprintf(&b, "    name: %s\n", fircYAMLQuote(route.Name))
		fmt.Fprintf(&b, "    interface: %s\n", fircYAMLQuote(iface))
		fmt.Fprintf(&b, "    enable: %t\n", route.Enabled)
		b.WriteString("    rules:\n")
		for _, item := range items {
			fmt.Fprintf(&b, "      - id: %s\n", fircYAMLQuote(fircShortID(seed+":"+item.Type+":"+item.Value, used)))
			fmt.Fprintf(&b, "        type: %s\n", fircYAMLQuote(item.Type))
			fmt.Fprintf(&b, "        rule: %s\n", fircYAMLQuote(item.Value))
			b.WriteString("        enable: true\n")
		}
	}
	if groups == 0 {
		return "", 0, 0
	}
	return b.String(), groups, rules
}

// fircSystemName маппит NDMS-имя интерфейса в kernel-имя тем же RCI-запросом,
// что использует firc: groups.yaml хранит kernel-имена (nwg0 и т.п.).
// Не удалось — возвращаем имя как есть.
func fircSystemName(httpClient *http.Client, baseURL, ndmsName string) string {
	payload := map[string]any{"show": map[string]any{"interface": map[string]any{
		"name":        ndmsName,
		"details":     "yes",
		"system-name": "yes",
	}}}
	body, status, err := keeneticRciPost(httpClient, baseURL, payload)
	if err != nil || status != http.StatusOK {
		return ndmsName
	}
	node, ok := jsonFindDeep(jsonParse(body), "system-name")
	if name, isStr := node.(string); ok && isStr && name != "" {
		return name
	}
	return ndmsName
}

// fircResolveIface выбирает интерфейс маршрутизации группы: имя из данных
// пира, иначе единственный WireGuard-интерфейс роутера. Возвращает NDMS-имя
// (для журнала) и kernel-имя (для groups.yaml).
func fircResolveIface(httpClient *http.Client, baseURL string, peer *Peer) (string, string, error) {
	ifaces, err := keeneticGetInterfaces(httpClient, baseURL)
	if err != nil {
		return "", "", err
	}

	ndms := ""
	switch {
	case peer.RouterIfName != "":
		if _, ok := ifaces[peer.RouterIfName]; !ok {
			names := make([]string, 0, len(ifaces))
			for name := range ifaces {
				names = append(names, name)
			}
			sort.Strings(names)
			return "", "", fmt.Errorf("интерфейс %q из данных пира не найден на роутере (есть: %s)",
				peer.RouterIfName, strings.Join(names, ", "))
		}
		ndms = peer.RouterIfName
	default:
		var wg []string
		for name := range ifaces {
			if strings.HasPrefix(strings.ToLower(name), "wireguard") {
				wg = append(wg, name)
			}
		}
		sort.Strings(wg)
		switch {
		case len(wg) == 1:
			ndms = wg[0]
		case len(wg) == 0:
			return "", "", fmt.Errorf("на роутере нет WireGuard-интерфейса — сначала настройте VPN")
		default:
			return "", "", fmt.Errorf("несколько WireGuard-интерфейсов (%s) — укажите имя интерфейса в данных роутера",
				strings.Join(wg, ", "))
		}
	}
	return ndms, fircSystemName(httpClient, baseURL, ndms), nil
}

// fircUploadFile заливает файл на роутер механизмом веб-панели Keenetic
// (страница «Внутреннее хранилище»): POST /rci/put {"filename","size"}
// открывает сессию и отдаёт порт, POST /fui (multipart port + Filedata)
// передаёт данные. fsPath — путь вида storage:/… (корень storage: = /opt).
func fircUploadFile(httpClient *http.Client, baseURL, fsPath string, content []byte) error {
	respBody, status, err := rciPostTo(httpClient, baseURL, "put",
		map[string]any{"filename": fsPath, "size": len(content)})
	if err != nil {
		return fmt.Errorf("rci/put: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("rci/put: HTTP %d: %s", status, responseSnippet(respBody))
	}
	var init struct {
		Port struct {
			Port string `json:"port"`
		} `json:"port"`
	}
	if err := json.Unmarshal(respBody, &init); err != nil || init.Port.Port == "" {
		return fmt.Errorf("rci/put: нет port.port в ответе: %s", responseSnippet(respBody))
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("port", init.Port.Port)
	fw, err := mw.CreateFormFile("Filedata", filepath.Base(fsPath))
	if err != nil {
		return fmt.Errorf("fui: %w", err)
	}
	if _, err := fw.Write(content); err != nil {
		return fmt.Errorf("fui: %w", err)
	}
	_ = mw.Close()

	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+"/fui", &buf)
	if err != nil {
		return fmt.Errorf("fui: %w", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fui: %w", err)
	}
	fuiBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("fui: HTTP %d: %s", resp.StatusCode, responseSnippet(fuiBody))
	}

	// Финализация сессии: панель завершает загрузку, когда GET /rci/put
	// перестаёт отдавать прогресс. Пока файл не скопирован — ждём.
	getURL := strings.TrimRight(baseURL, "/") + "/rci/put"
	for i := 0; i < 20; i++ {
		greq, _ := http.NewRequest(http.MethodGet, getURL, nil)
		gresp, err := httpClient.Do(greq)
		if err != nil {
			break
		}
		gbody, _ := io.ReadAll(gresp.Body)
		gresp.Body.Close()
		var progress struct {
			Progress map[string]string `json:"progress"`
		}
		if json.Unmarshal(gbody, &progress) == nil {
			if progress.Progress[fsPath] == "100" {
				return nil
			}
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("файл не скопировался за %s", time.Duration(20)*time.Second)
}

// fircGroupsTarget — путь groups.yaml в обозначении хранилищ Keenetic:
// значение disk из узла opkg (storage:/, OPKG:/, …) плюс путь внутри него.
// Корень этого хранилища — /opt, где установлен Entware: на роутере с
// Entware на флешке disk = "OPKG:/", на роутере с Entware во внутренней
// памяти — "storage:/". Без подстановки заливка уходит в чужое хранилище.
func fircGroupsTarget(disk string) string {
	return strings.TrimRight(strings.TrimSpace(disk), "/") + "/etc/firc/groups.yaml"
}

// fircVerifyGroupsSize сверяет размер groups.yaml на роутере с ожидаемым.
func fircVerifyGroupsSize(httpClient *http.Client, baseURL, want string) bool {
	out := fircExec(httpClient, baseURL,
		fmt.Sprintf(`/opt/bin/busybox wc -c < %s 2>/dev/null || echo MISSING`, fircGroupsPosixPath))
	return strings.TrimSpace(out) == want
}

// fircWriteFileB64 записывает файл на роутер через RCI exec: содержимое
// base64-кодируется и пишется чанками (первый чанк усекает файл). Работает
// независимо от файловой системы — запасной путь, когда заливка fui не
// удалась. Сверка размера — у вызывающего кода.
func fircWriteFileB64(httpClient *http.Client, baseURL, posixPath string, content []byte) error {
	enc := base64.StdEncoding.EncodeToString(content)
	const chunk = 8192 // символов base64 на один RCI exec
	for i := 0; i < len(enc); i += chunk {
		end := i + chunk
		if end > len(enc) {
			end = len(enc)
		}
		redirect := ">>"
		if i == 0 {
			redirect = ">" // первый чанк усекает файл
		}
		script := fmt.Sprintf(`echo '%s' | /opt/bin/busybox base64 -d %s %s`, enc[i:end], redirect, posixPath)
		if out := fircExec(httpClient, baseURL, script); strings.Contains(out, "error") || strings.Contains(out, "not found") {
			return fmt.Errorf("чанк %d: %s", i/chunk, strings.TrimSpace(out))
		}
	}
	return nil
}

// fircRunImportRoutes — импорт маршрутов «DNS маршрутизации» в firc:
// groups.yaml → заливка → перезапуск → проверка.
func fircRunImportRoutes(peer Peer) {
	fail := func(msg string) {
		fircImportAppendLog(msg)
		fircImportSetStatus("failed")
	}
	done := func(msg string) {
		fircImportAppendLog(msg)
		fircImportSetStatus("completed")
	}

	httpClient, baseURL, err := routerSession(&peer)
	if err != nil {
		fail(fmt.Sprintf("❌ Ошибка подключения к %s: %v\n", peer.RouterDomain, err))
		return
	}
	cmd := fircCmdClient(httpClient)

	fircImportAppendLog("🔎 Проверка: firc установлен...\n")
	if !entwarePresentOnDisk(cmd, baseURL) {
		fail("❌ Entware не установлен — сначала нажмите «Установить Entware»\n")
		return
	}
	if !fircPresentOnDisk(cmd, baseURL) {
		fail("❌ firc не установлен — сначала нажмите «Установить firc»\n")
		return
	}

	routes, err := loadDnsRoutes()
	if err != nil {
		fail("❌ не удалось прочитать маршруты «DNS маршрутизации»: " + err.Error() + "\n")
		return
	}
	if len(routes) == 0 {
		fail("❌ на странице «DNS маршрутизация» нет маршрутов\n")
		return
	}

	ndms, kernel, err := fircResolveIface(cmd, baseURL, &peer)
	if err != nil {
		fail("❌ интерфейс маршрутизации: " + err.Error() + "\n")
		return
	}

	yaml, groups, rules := buildFircGroupsYAML(routes, kernel)
	if groups == 0 {
		fail("❌ ни один маршрут не содержит доменов или подсетей\n")
		return
	}
	fircImportAppendLog(fmt.Sprintf("📦 Маршрутов: %d → групп firc: %d, правил: %d\n", len(routes), groups, rules))
	fircImportAppendLog(fmt.Sprintf("🔌 Интерфейс маршрутизации: %s (kernel: %s)\n", ndms, kernel))

	// Резервная копия текущего файла: импорт его заменяет.
	out := fircExec(cmd, baseURL,
		fmt.Sprintf(`[ -f %s ] && /opt/bin/busybox cp -f %s %s.bak && echo BAK=ok || echo BAK=skip`,
			fircGroupsPosixPath, fircGroupsPosixPath, fircGroupsPosixPath))
	if strings.Contains(out, "BAK=ok") {
		fircImportAppendLog("💾 Старый groups.yaml сохранён: " + fircGroupsPosixPath + ".bak\n")
	}

	// Хранилище Entware: значение disk из узла opkg — те же данные, что
	// получаем при проверке установки Entware. Корень этого хранилища
	// (/opt) и содержит groups.yaml.
	disk := ""
	if cfgBody, derr := entwareFetchState(cmd, baseURL); derr == nil {
		disk = cfgField(jsonParse(cfgBody), "disk", "disk")
	}
	content := []byte(yaml)
	want := fmt.Sprintf("%d", len(content))
	target := ""
	if disk != "" {
		target = fircGroupsTarget(disk)
		fircImportAppendLog("💾 Хранилище Entware: " + disk + " → " + target + "\n")
	} else {
		fircImportAppendLog("⚠️ disk не задан — запись через RCI exec\n")
	}

	// Заливка нового файла (rci/put + fui) в хранилище Entware.
	fircImportAppendLog(fmt.Sprintf("📤 Загрузка groups.yaml (%d КБ)...\n", len(content)/1024+1))
	placed := false
	if target != "" {
		if err := fircUploadFile(cmd, baseURL, target, content); err != nil {
			fircImportAppendLog("⚠️ заливка fui не удалась: " + err.Error() + "\n")
		} else if fircVerifyGroupsSize(cmd, baseURL, want) {
			placed = true
			fircImportAppendLog("   ↳ файл записан: " + want + " байт\n")
		} else {
			fircImportAppendLog("⚠️ файл записан не полностью\n")
		}
	}
	if !placed {
		// Запасной путь: запись через RCI exec (base64-чанки) — работает
		// независимо от файловой системы и её имени.
		fircImportAppendLog("🔁 Запасной путь: запись через RCI exec (base64)...\n")
		if err := fircWriteFileB64(cmd, baseURL, fircGroupsPosixPath, content); err != nil {
			fail("❌ не удалось записать groups.yaml: " + err.Error() + "\n")
			return
		}
		if !fircVerifyGroupsSize(cmd, baseURL, want) {
			out := fircExec(cmd, baseURL,
				fmt.Sprintf(`/opt/bin/busybox wc -c < %s 2>/dev/null || echo MISSING`, fircGroupsPosixPath))
			fail(fmt.Sprintf("❌ groups.yaml записан не полностью: %s байт вместо %s\n",
				strings.TrimSpace(out), want))
			return
		}
		fircImportAppendLog("   ↳ файл записан: " + want + " байт (через exec)\n")
	}

	// Перезапуск демона (в фоне — S99firc ждёт готовности демона).
	fircImportAppendLog("🔄 Перезапуск firc (/opt/etc/init.d/S99firc restart)...\n")
	state, out, err := fircRunBackground(cmd, baseURL, "/opt/var/firc-restart.done", "/opt/var/firc-restart.log",
		fmt.Sprintf(`/opt/etc/init.d/S99firc restart >/opt/var/firc-restart.log 2>&1 && echo OK > /opt/var/firc-restart.done || echo FAIL > /opt/var/firc-restart.done`),
		fircRestartTimeout)
	fircImportAppendLog(indentFircLines("перезапуск", out))
	if err != nil {
		fail("❌ перезапуск firc: " + err.Error() + "\n")
		return
	}
	if state != "OK" {
		fail("❌ перезапуск firc завершился с ошибкой (см. строки выше)\n")
		return
	}

	// Проверка: демон работает.
	out = fircExec(cmd, baseURL, `/opt/bin/busybox pidof fircd || echo NOT_RUNNING`)
	pid := strings.TrimSpace(out)
	if strings.Contains(pid, "NOT_RUNNING") || pid == "" {
		fail("❌ fircd не запустился после перезапуска (см. строки выше)\n")
		return
	}
	done(fmt.Sprintf("✅ Маршрутизация firc настроена: %d групп, %d правил, fircd работает (pid %s)\nГотово!\n", groups, rules, pid))
}

// applyFircImportRoutes запускает импорт маршрутов в firc для пира.
func (s *Server) applyFircImportRoutes(w http.ResponseWriter, r *http.Request) {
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

	if fircAnyRunning() {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "busy"})
		return
	}

	fircImportSetStatus("running")
	os.WriteFile(filepath.Join(logDir, fircImportLogFile),
		[]byte("Запуск импорта маршрутов «DNS маршрутизации» в firc...\n"), 0644)

	go fircRunImportRoutes(peer)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

// getFircImportRoutesStatus — статус и журнал импорта маршрутов в firc.
func (s *Server) getFircImportRoutesStatus(w http.ResponseWriter, r *http.Request) {
	status := "idle"
	stBytes, _ := os.ReadFile(filepath.Join(logDir, fircImportStatusFile))
	status = strings.TrimSpace(string(stBytes))

	logBytes, _ := os.ReadFile(filepath.Join(logDir, fircImportLogFile))

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status": status,
		"log":    string(logBytes),
	})
}
