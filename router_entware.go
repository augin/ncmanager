package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// entwareJob — текущая задача установки Entware. Отмена закрывает ctx:
// ожидание развёртывания, сетевые запросы и SSH-подключения прерываются,
// а запись статуса/лога после отмены подавляется (статус остаётся
// «cancelled», а не перетирается поздним «failed»).
type entwareJob struct {
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

var (
	entwareJobMu  sync.Mutex
	entwareJobCur *entwareJob
)

// entwareJobActive сообщает, есть ли запущенная задача установки.
func entwareJobActive() bool {
	entwareJobMu.Lock()
	defer entwareJobMu.Unlock()
	return entwareJobCur != nil
}

// entwareIsCancelled — текущая задача отменена пользователем.
func entwareIsCancelled() bool {
	entwareJobMu.Lock()
	defer entwareJobMu.Unlock()
	return entwareJobCur != nil && entwareJobCur.ctx.Err() != nil
}

// entwareJobContext — контекст текущей задачи (или Background).
func entwareJobContext() context.Context {
	entwareJobMu.Lock()
	defer entwareJobMu.Unlock()
	if entwareJobCur != nil {
		return entwareJobCur.ctx
	}
	return context.Background()
}

// entwareSleep ждёт d, но прерывается при отмене задачи. false — отменено.
func entwareSleep(d time.Duration) bool {
	ctx := entwareJobContext()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// entwareLogDir — каталог статуса/лога установки (переменная ради тестов,
// по умолчанию общий logDir).
var entwareLogDir = logDir

func entwareAppendLogRaw(msg string) {
	f, err := os.OpenFile(filepath.Join(entwareLogDir, entwareApplyLogFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(msg)
}

func entwareAppendLog(msg string) {
	entwareJobMu.Lock()
	if entwareJobCur != nil && entwareJobCur.ctx.Err() != nil {
		entwareJobMu.Unlock()
		return
	}
	entwareAppendLogRaw(msg)
	entwareJobMu.Unlock()
}

func entwareSetStatusRaw(status string) {
	os.WriteFile(filepath.Join(entwareLogDir, entwareApplyStatusFile), []byte(status), 0644)
}

func entwareSetStatus(status string) {
	entwareJobMu.Lock()
	defer entwareJobMu.Unlock()
	if entwareJobCur != nil && entwareJobCur.ctx.Err() != nil {
		return
	}
	entwareSetStatusRaw(status)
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

// cfgField достаёт строковое поле конфигурации opkg. В разных прошивках
// значение либо строка ({"disk":"storage:/"}), либо объект ({"disk":{"disk":
// "storage:/"}} или {"initrc":{"path":"…"}}) — для объекта берётся подполе
// sub, затем любое строковое значение.
func cfgField(v any, key, sub string) string {
	node, ok := jsonFindDeep(v, key)
	if !ok {
		return ""
	}
	if s, isStr := node.(string); isStr {
		return strings.TrimSpace(s)
	}
	m, isMap := node.(map[string]any)
	if !isMap {
		return ""
	}
	for _, k := range []string{key, sub} {
		if s, isStr := m[k].(string); isStr && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	for _, val := range m {
		if s, isStr := val.(string); isStr && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// entwareInstalled определяет, развёрнут ли Entware по конфигурации роутера:
// заданный диск И скрипт инициализации, отличный от значения по умолчанию —
// initrc выставляет установщик в конце развёртывания (/opt/etc/init.d/rc.unslung).
//
// Запрос show/opkg не используется: на части прошивок такого пути нет —
// роутер отвечает404 и пишет в журнал `not found: "opkg"`. Дополняет эту
// проверку файловая entwarePresentOnDisk: конфиг может остаться без initrc.
func entwareInstalled(cfgBody []byte) bool {
	cfg := jsonParse(cfgBody)
	if cfg == nil {
		return false
	}
	disk := cfgField(cfg, "disk", "disk")
	if disk == "" {
		return false
	}
	initrc := cfgField(cfg, "initrc", "path")
	// «/opt/etc/initrc» — значение до установки, его роутер сообщает, когда
	// система пакетов ещё не развёрнута.
	return initrc != "" && initrc != "/opt/etc/initrc"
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
	return strings.Contains(string(body), `"status":"error"`) || rciErrorText(body) != ""
}

// rciErrorText извлекает сообщение об ошибке из JSON-ответа RCI (в том числе
// pretty-printed, где `"status": "error"` разделён пробелами и обычный
// strings.Contains его не видит). Пустая строка — ошибок нет.
func rciErrorText(body []byte) string {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return ""
	}
	return findRciErrorText(v)
}

func findRciErrorText(v any) string {
	switch t := v.(type) {
	case map[string]any:
		if s, ok := t["status"].(string); ok && strings.EqualFold(s, "error") {
			if m, ok := t["message"].(string); ok && strings.TrimSpace(m) != "" {
				return m
			}
			return "status error"
		}
		for _, val := range t {
			if msg := findRciErrorText(val); msg != "" {
				return msg
			}
		}
	case []any:
		for _, val := range t {
			if msg := findRciErrorText(val); msg != "" {
				return msg
			}
		}
	}
	return ""
}

// entwareNdmcParse выполняет NDMS CLI-команду через RCI parse
// (`POST /rci/ [{"parse":"..."}]`) — тот же путь, которым пользуется
// веб-интерфейс/CLI роутера для команд вроде `no opkg disk`,
// `no system mount storage:`, `erase storage:`.
func entwareNdmcParse(httpClient *http.Client, baseURL, command string) error {
	body, status, err := rciPostTo(httpClient, baseURL, "", []map[string]string{{"parse": command}})
	if err != nil {
		return fmt.Errorf("%s: %v", command, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d: %s", command, status, responseSnippet(body))
	}
	if msg := rciErrorText(body); msg != "" {
		return fmt.Errorf("%s: %s", command, msg)
	}
	return nil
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

// Установщики Entware по семействам (документация Keenetic).
const (
	entwareInstallerAarch64 = "https://bin.entware.net/aarch64-k3.10/installer/aarch64-installer.tar.gz"
	entwareInstallerMipsel  = "https://bin.entware.net/mipselsf-k3.4/installer/mipsel-installer.tar.gz"
	entwareInstallerMips    = "https://bin.entware.net/mipssf-k3.4/installer/mips-installer.tar.gz"
)

// bigEndianModels — модели с big-endian mips из документации Keenetic
// (Ultra SE, Giga SE, DSL, Duo, Hopper DSL): им нужен mipssf. Остальным
// не-ARM моделям (включая Giga KN-1011, чей arch отдаёт просто "mips")
// ставится mipsel.
func bigEndianModels(hwID string) bool {
	switch strings.ToUpper(strings.TrimSpace(hwID)) {
	case "KN-2410", "KN-2510", "KN-2010", "KN-2110", "KN-3610":
		return true
	}
	return false
}

// entwareInstallerForArch подбирает URL установщика Entware.
//
// Правило: всё, что не ARM, — mipsel (поле arch у Keenetic не различает
// конец байт: KN-1011 отдаёт "mips", а установщик у неё mipsel — проверено
// на живом роутере, mipssf даёт «Exec format error»). ARM (aarch64) — свой
// установщик; исключение — big-endian модели из документации.
func entwareInstallerForArch(arch, hwID string) string {
	a := strings.ToLower(strings.TrimSpace(arch))
	// "arm64"/"armv7" и "aarch64" — всё ARM.
	if strings.HasPrefix(a, "arm") || strings.HasPrefix(a, "aarch") {
		return entwareInstallerAarch64
	}
	if bigEndianModels(hwID) {
		return entwareInstallerMips
	}
	return entwareInstallerMipsel
}

// entwareVersionInfo читает архитектуру и модель роутера из show/version.
func entwareVersionInfo(httpClient *http.Client, baseURL string) (arch, hwID string, err error) {
	body, status, err := keeneticRciGet(httpClient, baseURL, "show/version")
	if err != nil {
		return "", "", err
	}
	if status != http.StatusOK {
		return "", "", fmt.Errorf("show/version HTTP %d", status)
	}
	var resp struct {
		Arch string `json:"arch"`
		HwID string `json:"hw_id"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", "", err
	}
	return strings.TrimSpace(resp.Arch), strings.TrimSpace(resp.HwID), nil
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
	// Процесс установщика не смог запуститься — например, «Exec format
	// error» после установки установщика не того конца байт.
	if strings.Contains(line, "failed to start") {
		return true
	}
	return strings.Contains(line, "exit code") && !strings.Contains(line, "exit code 0")
}

// resetDiskEntware подготавливает внутреннее хранилище перед установкой:
// сбрасывает disk (NDMS CLI `no opkg disk`), размонтирует хранилище
// (`no system mount storage:`) и очищает его (`erase storage:`). Все
// команды идут через RCI parse — тот же путь, что у CLI роутера.
//
// Без сброса повторный set может не запустить установщик, а остатки прошлой
// неудачной попытки на storage:/ мешают новой установке.
func resetDiskEntware(httpClient *http.Client, baseURL string, cfgBody []byte) error {
	hasDisk := cfgField(jsonParse(cfgBody), "disk", "disk") != ""
	if hasDisk {
		entwareAppendLog("↩ предыдущая попытка: сбрасываем disk (no opkg disk)...\n")
		if err := entwareNdmcParse(httpClient, baseURL, "no opkg disk"); err != nil {
			entwareAppendLog(fmt.Sprintf("   ↳ сброс не выполнен: %v\n", err))
			return fmt.Errorf("не удалось сбросить disk: %v", err)
		}
		// Даём NDMS снять настройку и дождаться, пока disk исчезнет из opkg.
		deadline := time.Now().Add(10 * time.Second)
		cleared := false
		for {
			cfgBody, stateErr := entwareFetchState(httpClient, baseURL)
			if stateErr == nil && cfgField(jsonParse(cfgBody), "disk", "disk") == "" {
				cleared = true
				break
			}
			if time.Now().After(deadline) {
				break
			}
			if !entwareSleep(500 * time.Millisecond) {
				return fmt.Errorf("установка отменена")
			}
		}
		if !cleared {
			if cfgBody, stateErr := entwareFetchState(httpClient, baseURL); stateErr == nil {
				if left := cfgField(jsonParse(cfgBody), "disk", "disk"); left != "" {
					entwareAppendLog("   ↳ disk остался: " + left + "\n")
				}
			}
			return fmt.Errorf("disk не сбросился за отведённое время")
		}
		entwareAppendLog("   ↳ disk сброшен\n")
	}

	// Размонтирование: если раздела нет/уже размонтирован — команда может
	// вернуть ошибку, не считаем её фатальной: итог проверит erase.
	if err := entwareNdmcParse(httpClient, baseURL, "no system mount storage:"); err != nil {
		entwareAppendLog(fmt.Sprintf("   ↳ размонтирование storage: %v\n", err))
	} else {
		entwareAppendLog("   ↳ storage: размонтирован\n")
	}

	entwareAppendLog("🧹 Очистка диска storage:/ (erase storage:)...\n")
	if err := entwareNdmcParse(httpClient, baseURL, "erase storage:"); err != nil {
		entwareAppendLog(fmt.Sprintf("   ↳ очистка не выполнена: %v\n", err))
		return fmt.Errorf("не удалось очистить storage:/: %v", err)
	}
	entwareAppendLog("   ↳ диск storage:/ очищен\n")

	// Возвращаем раздел в работу после очистки: без монтирования
	// последующая установка (opkg disk storage:/) получает «mount point is
	// not found» и не может развернуть хранилище.
	entwareAppendLog("📂 Монтирование storage:/ обратно...\n")
	if err := entwareNdmcParse(httpClient, baseURL, "system mount storage:"); err != nil {
		entwareAppendLog(fmt.Sprintf("   ↳ монтирование не выполнено: %v\n", err))
		return fmt.Errorf("не удалось смонтировать storage:/: %v", err)
	}
	entwareAppendLog("   ↳ storage: смонтирован\n")
	return nil
}

// entwareFetchState читает конфигурацию Entware с роутера (узел opkg).
//
// show/opkg не спрашиваем: на части прошивок такого пути нет — роутер
// отвечает404 и пишет в журнал `not found: "opkg"`, а запрос идёт каждые
// 10 секунд во время установки. Ошибка возвращается наружу: сбой чтения
// нельзя трактовать как «не установлен» — иначе кнопка установки
// включится на уже настроенном роутере.
func entwareFetchState(httpClient *http.Client, baseURL string) (cfgBody []byte, err error) {
	body, _, err := keeneticRciGet(httpClient, baseURL, "opkg")
	if err != nil {
		return nil, err
	}
	return body, nil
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
// entwareStatusTimeout — потолок времени ответа статуса. Проверка ходит на
// роутер (авторизация + компоненты + состояние), а путь через KeenDNS
// плавается: один IP релея мёртв, другой то живой. Браузер ждёт не больше
// 180с, поэтому ответ обязан прийти раньше — с запасом на повторы.
const entwareStatusTimeout = 150 * time.Second

// Повторы проверки: релейный путь часто отдаёт транзиентные сбои (dial i/o
// timeout, TLS handshake timeout, неполный ответ), и одна попытка при// здоровом роутере выглядит как «недоступен».
const (
	probeAttempts = 3
	probeDelay    = 3 * time.Second
)

// probeRetryable — ошибка, при которой имеет смысл повтор: роутер молчит
// или ответ пришёл неполным. Постоянные причины (нет данных роутера,
// нет компонента OPKG) не повторяем.
func probeRetryable(msg string) bool {
	for _, m := range []string{
		"роутер недоступен",
		"не удалось получить компоненты",
		"не удалось прочитать состояние",
		"роутер не ответил",
		"не удалось проверить",
	} {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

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

	// Работа в фоне: если роутер недоступен, полная проверка может идти
	// до 150с (таймауты авторизации), а браузер отвалится раньше.
	done := make(chan entwareState, 1)
	go func() { done <- probeEntwareState(peer) }()

	select {
	case st := <-done:
		writeEntwareState(w, st)
	case <-time.After(entwareStatusTimeout):
		writeEntwareState(w, entwareState{
			Message: fmt.Sprintf("роутер не ответил за %d сек — проверьте доступность (путь через KeenDNS сейчас медленный или заблокирован)",
				int(entwareStatusTimeout.Seconds())),
		})
	}
}

// probeEntwareState — сама проверка поддержки и состояния Entware.
func probeEntwareState(peer *Peer) entwareState {
	var st entwareState
	for attempt := 1; attempt <= probeAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(probeDelay)
		}
		st = probeEntwareStateOnce(peer)
		if !probeRetryable(st.Message) {
			return st
		}
	}
	return st
}

func probeEntwareStateOnce(peer *Peer) entwareState {
	// Сессия переиспользуется между проверками: без этого каждая проверка
	// делала свежий логин и кнопки висели на медленном пути (см. routerSession).
	httpClient, baseURL, err := routerSession(peer)
	if err != nil {
		return entwareState{Message: "роутер недоступен: " + err.Error()}
	}

	components, err := keeneticGetComponents(httpClient, baseURL)
	if err != nil {
		return entwareState{Message: "не удалось получить компоненты: " + err.Error()}
	}
	opkg, found := findComponent(components, "opkg")
	if !found || !opkg.Installed {
		return entwareState{Message: "роутер не поддерживает установку: компонент OPKG не установлен"}
	}

	cfgBody, stateErr := entwareFetchState(httpClient, baseURL)
	if stateErr != nil {
		return entwareState{Message: "не удалось прочитать состояние Entware: " + stateErr.Error()}
	}
	installed := entwareInstalled(cfgBody)
	if !installed && entwarePresentOnDisk(httpClient, baseURL) {
		// Конфиг может не содержать initrc — на живом роутере после
		// установки там оставался только disk, хотя система пакетов на месте.
		installed = true
	}
	st := entwareState{Supported: true, Installed: installed}
	if st.Installed {
		st.Message = "Entware уже установлен"
	} else {
		st.Message = "установка доступна"
	}
	return st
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

	// Реальная задача — в памяти процесса. Файл status=running без задачи
	// (например, сервер перезапустили посреди установки) не считается
	// занятостью, иначе установка «висела» бы вечно.
	entwareJobMu.Lock()
	if entwareJobCur != nil {
		entwareJobMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "busy"})
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &entwareJob{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	entwareJobCur = job
	entwareAppendLogRaw("Запуск установки Entware...\n")
	entwareSetStatusRaw("running")
	entwareJobMu.Unlock()

	go entwareRunInstall(peer, job)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

// cancelEntwareApply отменяет текущую установку Entware: помечает статус
// «cancelled» и рвёт контекст задачи (ожидание и сетевые вызовы).
func (s *Server) cancelEntwareApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	entwareJobMu.Lock()
	job := entwareJobCur
	cancelled := false
	if job != nil && job.ctx.Err() == nil {
		job.cancel()
		entwareAppendLogRaw("⏹ Установка отменена пользователем.\n")
		entwareSetStatusRaw("cancelled")
		cancelled = true
	}
	entwareJobMu.Unlock()

	// Даём задаче короткое время на кооперативное завершение (контекст
	// рвёт сетевые вызовы и SSH), чтобы повторный запуск сразу после
	// отмены не упёрся в ещё живой старый процесс.
	if cancelled && job != nil {
		select {
		case <-job.done:
		case <-time.After(2 * time.Second):
		}
	}

	w.Header().Set("Content-Type", "application/json")
	status := "idle"
	if cancelled || (job != nil && job.ctx.Err() != nil) {
		status = "cancelled"
	}
	json.NewEncoder(w).Encode(map[string]string{"status": status})
}

func (s *Server) getEntwareApplyStatus(w http.ResponseWriter, r *http.Request) {
	status := "idle"
	stBytes, _ := os.ReadFile(filepath.Join(entwareLogDir, entwareApplyStatusFile))
	status = strings.TrimSpace(string(stBytes))

	// Статус «running» без живой задачи (сервер перезапущен) — не висим:
	// переводим в failed с понятной причиной.
	if status == "running" && !entwareJobActive() {
		status = "failed"
		entwareJobMu.Lock()
		entwareAppendLogRaw("⚠️ Установка прервана: процесс сервера был перезапущен.\n")
		entwareSetStatusRaw(status)
		entwareJobMu.Unlock()
	}

	logBytes, _ := os.ReadFile(filepath.Join(entwareLogDir, entwareApplyLogFile))

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status": status,
		"log":    string(logBytes),
	})
}

// entwareRunInstall выполняет установку Entware и смену пароля SSH.
// entwarePresentOnDisk — прямая проверка файлов Entware в /opt. Нужна,
// потому что конфиг может не содержать initrc: на живом роутере после
// установки там оставался только disk, хотя система пакетов на месте.
// Проверка идёт через /bin/sh (шелл NDMS) — не зависит от работоспособности
// /opt/bin/sh, который может быть сломан.
func entwarePresentOnDisk(httpClient *http.Client, baseURL string) bool {
	script := `[ -x /opt/etc/init.d/rc.unslung ] && [ -x /opt/bin/busybox ] && echo ENTWARE_PRESENT`
	out, ran := entwareExecRCI(httpClient, baseURL, "/bin/sh", script)
	return ran && strings.Contains(out, "ENTWARE_PRESENT")
}

// entwareRouterLogDone — установщик дошёл до последнего шага. Формат локален
// («[5/5] Установка системы пакетов "Entware" завершена!»), поэтому// опираемся на номер шага.
func entwareRouterLogDone(line string) bool {
	return strings.Contains(line, "[5/5]") && strings.Contains(line, "Entware")
}

// entwareLogLineTime разбирает дату системного лога роутера
// («[I] Dec  1 01:32:42 ndm: …»). false — строка не разобрана: это может
// быть фрагмент со сдвинутого кольцевого буфера журнала, и решения
// (ошибка/завершение) на таких строках принимать нельзя.
func entwareLogLineTime(line string) (time.Time, bool) {
	s := strings.TrimSpace(line)
	if i := strings.Index(s, "] "); i >= 0 && strings.HasPrefix(s, "[") {
		s = strings.TrimSpace(s[i+2:])
	} else {
		return time.Time{}, false
	}
	if len(s) < 15 {
		return time.Time{}, false
	}
	ts, err := time.Parse("Jan _2 15:04:05", s[:15])
	if err != nil {
		return time.Time{}, false
	}
	now := time.Now()
	ts = time.Date(now.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, now.Location())
	if ts.After(now.Add(24 * time.Hour)) {
		ts = ts.AddDate(-1, 0, 0) // запись из прошлого года
	}
	return ts, true
}

func entwareRunInstall(peer Peer, job *entwareJob) {
	defer func() {
		job.cancel()
		entwareJobMu.Lock()
		if entwareJobCur == job {
			entwareJobCur = nil
		}
		entwareJobMu.Unlock()
		close(job.done)
	}()
	fail := func(msg string) {
		if entwareIsCancelled() {
			return
		}
		entwareAppendLog(msg)
		entwareSetStatus("failed")
	}
	done := func(msg string) {
		if entwareIsCancelled() {
			return
		}
		entwareAppendLog(msg)
		entwareSetStatus("completed")
	}
	// Выход по отмене пользователем: статус уже выставлен в cancelled.
	ifCancelled := func() bool { return entwareIsCancelled() }

	httpClient, baseURL, err := keeneticSetupClientCtx(job.ctx, peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		if ifCancelled() {
			return
		}
		fail(fmt.Sprintf("❌ Ошибка подключения к %s: %v\n", peer.RouterDomain, err))
		return
	}
	if ifCancelled() {
		return
	}

	entwareAppendLog("🔎 Проверка поддержки установки...\n")
	components, err := keeneticGetComponents(httpClient, baseURL)
	if err != nil {
		if ifCancelled() {
			return
		}
		fail(fmt.Sprintf("❌ не удалось получить компоненты: %v\n", err))
		return
	}
	if ifCancelled() {
		return
	}
	opkg, found := findComponent(components, "opkg")
	if !found || !opkg.Installed {
		fail("❌ Роутер не поддерживает установку: компонент OPKG не установлен — сначала «Настроить компоненты»\n")
		return
	}

	cfgBody, stateErr := entwareFetchState(httpClient, baseURL)
	if stateErr != nil {
		if ifCancelled() {
			return
		}
		fail("❌ не удалось прочитать состояние Entware: " + stateErr.Error() + "\n")
		return
	}
	if ifCancelled() {
		return
	}

	installed := entwareInstalled(cfgBody)
	if !installed && entwarePresentOnDisk(httpClient, baseURL) {
		installed = true
		entwareAppendLog("✅ Entware найден на диске (/opt), в конфиге initrc отсутствует\n")
	}
	if ifCancelled() {
		return
	}

	if installed {
		entwareAppendLog("✅ Entware уже установлен\n")
	} else {
		if err := entwareDoInstall(httpClient, baseURL, cfgBody); err != nil {
			if ifCancelled() {
				return
			}
			fail("❌ " + err.Error() + "\n")
			return
		}
		if ifCancelled() {
			return
		}
		entwareAppendLog("✅ Entware установлен\n")
	}

	if err := keeneticSave(httpClient, baseURL); err != nil {
		entwareAppendLog(fmt.Sprintf("⚠️ сохранение конфигурации: %v\n", err))
	} else {
		entwareAppendLog("✅ конфигурация сохранена\n")
	}
	if ifCancelled() {
		return
	}

	// Контракт флоу: Entware установлен ⇒ пароль SSH = пароль роутера.
	// Шаг выполняется и в ветке «уже установлен»: статус кнопки мог
	// устареть, а предыдущая попытка могла прерваться после установки.
	entwareAppendLog("🔑 Смена пароля Entware на пароль роутера...\n")
	method, err := entwareChangePassword(httpClient, baseURL, routerSSHHost(peer.RouterDomain), peer.RouterPassword)
	if err != nil {
		if ifCancelled() {
			return
		}
		fail("❌ " + err.Error() + "\n")
		return
	}
	if ifCancelled() {
		return
	}
	entwareAppendLog(fmt.Sprintf("✅ Пароль Entware (root) заменён на пароль роутера (%s, подтверждено)\n", method))
	done("Готово!\n")
}

// entwareDoInstall выполняет установку Entware во внутреннюю память роутера:
// сброс остатков прошлой попытки, подбор установщика по архитектуре, запуск
// через RCI и ожидание с трансляцией журнала роутера. nil — установлено.
func entwareDoInstall(httpClient *http.Client, baseURL string, cfgBody []byte) error {
	if entwareIsCancelled() {
		return fmt.Errorf("установка отменена")
	}
	// Перед установкой: сбросить disk (если задан), размонтировать и очистить
	// внутреннее хранилище от остатков прошлой попытки.
	if err := resetDiskEntware(httpClient, baseURL, cfgBody); err != nil {
		return err
	}
	if entwareIsCancelled() {
		return fmt.Errorf("установка отменена")
	}

	arch, hwID, err := entwareVersionInfo(httpClient, baseURL)
	if err != nil {
		return fmt.Errorf("не удалось определить архитектуру роутера: %v", err)
	}
	installerURL := entwareInstallerForArch(arch, hwID)
	archLabel := arch
	if archLabel == "" {
		archLabel = "поле arch отсутствует"
	}
	if hwID != "" {
		archLabel += " (" + hwID + ")"
	}
	entwareAppendLog(fmt.Sprintf("📦 Установка Entware во внутреннюю память (storage:/), архитектура %s...\n", archLabel))
	entwareAppendLog("   ↳ " + installerURL + "\n")

	// Отсечка системного лога роутера и «момент запуска»: из журнала
	// транслируем ход установки, но только записи не старше запуска (см.
	// entwareLogLineSince — иначе старая ошибка прервёт успешную установку).
	startedAt := time.Now().Add(-2 * time.Minute)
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
		return fmt.Errorf("роутер отклонил установку (HTTP %d): %s", httpStatus, strings.TrimSpace(string(body)))
	case rciHasError(body):
		return fmt.Errorf("роутер отклонил установку: %s", strings.TrimSpace(string(body)))
	}

	entwareAppendLog("⏳ Ожидание развёртывания Entware (до 8 минут)...\n")
	deadline := time.Now().Add(entwareInstallTimeout)
	lastReport := time.Now()
	for time.Now().Before(deadline) {
		if !entwareSleep(entwarePollInterval) {
			return fmt.Errorf("установка отменена")
		}
		if entwareIsCancelled() {
			return fmt.Errorf("установка отменена")
		}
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
					ts, parsed := entwareLogLineTime(line)
					if parsed && ts.Before(startedAt) {
						// Запись прошлой попытки (журнал прочитан с начала):
						// ни показываем, ни учитываем.
						continue
					}
					entwareAppendLog("   ↳ " + line + "\n")
					if !parsed {
						// Фрагмент со сдвинутого буфера: показали, но на
						// нём никаких решений не принимаем.
						continue
					}
					if entwareRouterLogFailed(line) {
						return fmt.Errorf("установка прервана на роутере (см. строки выше)")
					}
					// Последний шаг установщика — завершение: конфиг может
					// остаться без initrc, поэтому полагаемся и на журнал.
					if entwareRouterLogDone(line) {
						return nil
					}
				}
			}
		}

		// Ошибка чтения во время ожидания — транзиентная, просто ждём дальше.
		cfgBody, stateErr := entwareFetchState(httpClient, baseURL)
		if stateErr == nil && entwareInstalled(cfgBody) {
			return nil
		}
	}
	return fmt.Errorf("таймаут: Entware не установился за отведённое время")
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

// entwareExecVariants — варианты RCI-представления CLI-команды
// `exec {path} [{arg1} … [{arg8}]]`: аргументы становятся ключами с именами
// из синтаксиса (path, arg1, arg2), кавычки не участвуют.
func entwareExecVariants(path, script string) []rciExecVariant {
	return []rciExecVariant{
		// path=sh, arg1=-c, arg2=скрипт — это и есть «exec sh»
		{"", map[string]any{"exec": map[string]any{"path": path, "arg1": "-c", "arg2": script}}},
		// ресурс /rci/exec
		{"/exec", map[string]any{"path": path, "arg1": "-c", "arg2": script}},
		// запасная форма: первый аргумент — сам скрипт
		{"", map[string]any{"exec": map[string]any{"path": path, "arg1": script}}},
	}
}

// entwareExecShRCI выполняет shell-скрипт на роутере RCI-командой exec —
// CLI-синтаксис `exec {path} [{arg1} … [{arg8}]]` отражается в JSON как
// {"exec":{"path":…,"arg1":…}}. Кавычки не нужны вообще: аргументы уходят
// строками JSON. Возвращает вывод и флаг «скрипт точно выполнялся».
//
// Сначала «sh» (как в CLI), при неудаче — /bin/sh (шелл NDMS): «sh» может
// резолвиться в сломанный /opt/bin/sh, например после установки установщика
// не того конца байт («Exec format error»).
func entwareExecShRCI(httpClient *http.Client, baseURL, script string) (string, bool) {
	if out, ran := entwareExecRCI(httpClient, baseURL, "sh", script); ran {
		return out, true
	}
	return entwareExecRCI(httpClient, baseURL, "/bin/sh", script)
}

// entwareExecRCI выполняет скрипт через exec с указанной программой.
func entwareExecRCI(httpClient *http.Client, baseURL, path, script string) (string, bool) {
	var lastNote string
	for _, v := range entwareExecVariants(path, script) {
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
		// exec не дошёл до скрипта (программа не запустилась) — это не вывод
		// нашего скрипта, а причина попробовать другой вариант.
		if strings.Contains(text, "Failed to execute") || strings.Contains(text, "Exec format error") {
			compact := strings.Join(strings.Fields(text), " ")
			if len(compact) > 160 {
				compact = compact[:160] + "…"
			}
			lastNote = "программа не запустилась: " + compact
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
		if entwareIsCancelled() {
			return nil
		}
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
	if entwareIsCancelled() {
		return "", fmt.Errorf("установка отменена")
	}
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
	if entwareIsCancelled() {
		return "", fmt.Errorf("установка отменена")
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
		if entwareIsCancelled() {
			return "", fmt.Errorf("установка отменена")
		}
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
	if entwareIsCancelled() {
		return "", fmt.Errorf("установка отменена")
	}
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
		if entwareIsCancelled() {
			return "", fmt.Errorf("установка отменена")
		}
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
		if !entwareSleep(entwareSSHDelay) {
			return "", fmt.Errorf("установка отменена")
		}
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
		if entwareIsCancelled() {
			return "", fmt.Errorf("установка отменена")
		}
		if _, err := entwareSSHRun(addr, entwareSSHUser, newPassword, "exit 0", ""); err == nil {
			return method + ", " + via, nil
		}
		if !entwareSleep(entwareSSHVerifyDelay) {
			return "", fmt.Errorf("установка отменена")
		}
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

// entwareSSHDial — подключение по SSH с контекстом задачи установки:
// отмена прерывает ожидание соединения.
func entwareSSHDial(addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	ctx := entwareJobContext()
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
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
	client, err := entwareSSHDial(addr, config)
	if err != nil {
		return "", err
	}
	defer client.Close()
	// Отмена задачи установки рвёт текущую SSH-сессию (Wait может ждать долго).
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-entwareJobContext().Done():
			client.Close()
		case <-done:
		}
	}()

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
