package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Проверка обновлений AmneziaWG — по образцу pumbaX/awg-multi-script:
// версии апстрима узнаём через `git ls-remote --tags` (без GitHub API и его
// лимита 60 запросов/час на IP), кэшируем на 6 часов и обновляем в фоне.
// Установленные теги (tools и модуль ядра) запоминаем при установке, т.к.
// version.h апстрима не всегда меняется между тегами; без файла-метки
// откатываемся на версию из `awg -v` / `modinfo`.
const (
	amneziaModRepo        = "https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git"
	amneziaToolsRepo      = "https://github.com/amnezia-vpn/amneziawg-tools.git"
	amneziaUpdateCheckTTL = 6 * time.Hour
	amneziaUpdateErrorTTL = 10 * time.Minute
)

var (
	amneziaToolsTagFile  = "data/amnezia-tools.tag"
	amneziaModuleTagFile = "data/amnezia-module.tag"
	amneziaUpstreamPath  = "data/amnezia-upstream.json"
	// amneziaGitLsRemote выделено под переменную ради тестов.
	amneziaGitLsRemote = func(repo string) ([]byte, error) {
		return execWithTimeout(20*time.Second, "git", "ls-remote", "--tags", "--refs", repo)
	}
)

type amneziaUpstreamState struct {
	ModuleTag string    `json:"moduleTag,omitempty"`
	ToolsTag  string    `json:"toolsTag,omitempty"`
	Checked   time.Time `json:"checked,omitempty"`
	Err       string    `json:"-"`
}

var (
	amneziaUpstreamMu         sync.Mutex
	amneziaUpstreamLoaded     bool
	amneziaUpstreamCache      amneziaUpstreamState
	amneziaUpstreamRefreshing bool
)

// parseAmneziaVersion разбирает версию вида 3.1.20261113-02 (с префиксом v
// или без) в числовые компоненты: [3,1,20261113,2]. Нечисловые суффиксы
// (например, kmod-теги) не принимаются.
func parseAmneziaVersion(s string) ([]int, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if s == "" {
		return nil, false
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	if len(parts) == 0 {
		return nil, false
	}
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		nums = append(nums, n)
	}
	if len(nums) == 0 {
		return nil, false
	}
	return nums, true
}

// compareAmneziaVersions возвращает 1, если a новее b, -1 если старее, 0
// если равны (или версии не распознаны).
func compareAmneziaVersions(a, b string) int {
	va, oka := parseAmneziaVersion(a)
	vb, okb := parseAmneziaVersion(b)
	if !oka || !okb {
		return 0
	}
	n := len(va)
	if len(vb) > n {
		n = len(vb)
	}
	for i := 0; i < n; i++ {
		x, y := 0, 0
		if i < len(va) {
			x = va[i]
		}
		if i < len(vb) {
			y = vb[i]
		}
		if x > y {
			return 1
		}
		if x < y {
			return -1
		}
	}
	return 0
}

// amneziaUpdateAvailable: версия latest строго новее установленной.
func amneziaUpdateAvailable(installed, latest string) bool {
	if strings.TrimSpace(installed) == "" || strings.TrimSpace(latest) == "" {
		return false
	}
	return compareAmneziaVersions(latest, installed) > 0
}

// amneziaInstalledToolsVersion вытаскивает версию из вывода `awg -v`:
// «amneziawg-tools v1.0.20260618-2 - https://amnezia.org» → «1.0.20260618-2».
func amneziaInstalledToolsVersion(out string) string {
	fields := strings.Fields(out)
	for i, f := range fields {
		if strings.Contains(strings.ToLower(f), "amneziawg-tools") || strings.Contains(strings.ToLower(f), "amneziawg tools") {
			for j := i + 1; j < len(fields) && j <= i+2; j++ {
				cand := strings.TrimPrefix(strings.TrimPrefix(fields[j], "v"), "V")
				if _, ok := parseAmneziaVersion(cand); ok {
					return cand
				}
			}
		}
	}
	for _, f := range fields {
		cand := strings.TrimPrefix(strings.TrimPrefix(f, "v"), "V")
		if _, ok := parseAmneziaVersion(cand); ok {
			return cand
		}
	}
	return ""
}

// amneziaInstalledModuleVersion возвращает версию установленного модуля ядра
// (modinfo -F version amneziawg), с запасным поиском по .ko в DKMS, если для
// текущего ядра модуль не собран/не установлен.
func amneziaInstalledModuleVersion() string {
	if out, err := execWithTimeout(5*time.Second, "modinfo", "-F", "version", "amneziawg"); err == nil {
		v := strings.TrimSpace(string(out))
		if _, ok := parseAmneziaVersion(v); ok {
			return v
		}
	}
	patterns := []string{
		"/lib/modules/*/updates/dkms/amneziawg.ko*",
		"/lib/modules/*/extra/amneziawg.ko*",
	}
	best := ""
	seen := map[string]bool{}
	for _, pattern := range patterns {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			if seen[f] {
				continue
			}
			seen[f] = true
			out, err := execWithTimeout(5*time.Second, "modinfo", "-F", "version", f)
			if err != nil {
				continue
			}
			v := strings.TrimSpace(string(out))
			if _, ok := parseAmneziaVersion(v); !ok {
				continue
			}
			if best == "" || compareAmneziaVersions(v, best) > 0 {
				best = v
			}
		}
	}
	return best
}

// latestAmneziaTagFromLsRemote разбирает вывод `git ls-remote --tags --refs`
// и выбирает старший тег по числовой версии.
func latestAmneziaTagFromLsRemote(out []byte) string {
	best := ""
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ref := fields[len(fields)-1]
		tag := strings.TrimPrefix(ref, "refs/tags/")
		if tag == ref || tag == "" {
			continue
		}
		if _, ok := parseAmneziaVersion(tag); !ok {
			continue
		}
		if best == "" || compareAmneziaVersions(tag, best) > 0 {
			best = tag
		}
	}
	return best
}

// fetchLatestAmneziaTag запрашивает теги репозитория через git ls-remote.
// Возвращает исходное имя тега (например, v3.1.20261113-02).
func fetchLatestAmneziaTag(repo string) (string, error) {
	out, err := amneziaGitLsRemote(repo)
	if err != nil {
		return "", err
	}
	best := latestAmneziaTagFromLsRemote(out)
	if best == "" {
		return "", fmt.Errorf("подходящих тегов не найдено")
	}
	return best, nil
}

// amneziaUpstreamLoadLocked подгружает кэш последних тегов с диска.
func amneziaUpstreamLoadLocked() {
	if amneziaUpstreamLoaded {
		return
	}
	amneziaUpstreamLoaded = true
	b, err := os.ReadFile(amneziaUpstreamPath)
	if err != nil {
		return
	}
	var st amneziaUpstreamState
	if json.Unmarshal(b, &st) == nil {
		amneziaUpstreamCache = st
	}
}

func amneziaUpstreamFreshLocked(now time.Time) bool {
	if amneziaUpstreamCache.Checked.IsZero() {
		return false
	}
	ttl := amneziaUpdateCheckTTL
	if amneziaUpstreamCache.Err != "" {
		ttl = amneziaUpdateErrorTTL
	}
	return now.Sub(amneziaUpstreamCache.Checked) < ttl
}

// amneziaUpstreamRefresh обновляет кэш тегов через git ls-remote (оба
// репозитория параллельно). Ошибка одного репозитория не затирает его
// прежний тег и не мешает обновить второй.
func amneziaUpstreamRefresh() {
	type result struct {
		tag string
		err error
	}
	modCh := make(chan result, 1)
	toolsCh := make(chan result, 1)
	go func() {
		t, err := fetchLatestAmneziaTag(amneziaModRepo)
		modCh <- result{t, err}
	}()
	go func() {
		t, err := fetchLatestAmneziaTag(amneziaToolsRepo)
		toolsCh <- result{t, err}
	}()
	mr := <-modCh
	tr := <-toolsCh

	var errs []string
	if mr.err != nil {
		errs = append(errs, "модуль: "+mr.err.Error())
	}
	if tr.err != nil {
		errs = append(errs, "tools: "+tr.err.Error())
	}

	amneziaUpstreamMu.Lock()
	amneziaUpstreamLoadLocked()
	if mr.err == nil && mr.tag != "" {
		amneziaUpstreamCache.ModuleTag = mr.tag
	}
	if tr.err == nil && tr.tag != "" {
		amneziaUpstreamCache.ToolsTag = tr.tag
	}
	amneziaUpstreamCache.Err = strings.Join(errs, "; ")
	amneziaUpstreamCache.Checked = time.Now()
	st := amneziaUpstreamCache
	amneziaUpstreamMu.Unlock()

	// Успешный результат переживает перезапуск сервера.
	if st.Err == "" {
		if err := os.MkdirAll(filepath.Dir(amneziaUpstreamPath), 0755); err == nil {
			if b, err := json.Marshal(st); err == nil {
				_ = os.WriteFile(amneziaUpstreamPath, b, 0644)
			}
		}
	}
}

// amneziaUpstreamGet возвращает последние известные теги; если кэш устарел,
// запускает фоновое обновление и не блокирует ответ.
func amneziaUpstreamGet() (modTag, toolsTag, errText string, pending bool) {
	amneziaUpstreamMu.Lock()
	amneziaUpstreamLoadLocked()
	now := time.Now()
	stale := !amneziaUpstreamFreshLocked(now)
	if stale && !amneziaUpstreamRefreshing {
		amneziaUpstreamRefreshing = true
		go func() {
			amneziaUpstreamRefresh()
			amneziaUpstreamMu.Lock()
			amneziaUpstreamRefreshing = false
			amneziaUpstreamMu.Unlock()
		}()
	}
	pending = amneziaUpstreamRefreshing && amneziaUpstreamCache.ModuleTag == "" && amneziaUpstreamCache.ToolsTag == ""
	modTag = amneziaUpstreamCache.ModuleTag
	toolsTag = amneziaUpstreamCache.ToolsTag
	errText = amneziaUpstreamCache.Err
	amneziaUpstreamMu.Unlock()
	return
}

// amneziaResolveInstallTags определяет теги для установки/обновления:
// свежий git ls-remote, при недоступности — теги из кэша (может быть пусто,
// тогда установщик скачает основную ветку).
func amneziaResolveInstallTags() (modTag, toolsTag string) {
	type result struct {
		tag string
		err error
	}
	modCh := make(chan result, 1)
	toolsCh := make(chan result, 1)
	go func() {
		t, err := fetchLatestAmneziaTag(amneziaModRepo)
		modCh <- result{t, err}
	}()
	go func() {
		t, err := fetchLatestAmneziaTag(amneziaToolsRepo)
		toolsCh <- result{t, err}
	}()
	mr := <-modCh
	tr := <-toolsCh

	amneziaUpstreamMu.Lock()
	amneziaUpstreamLoadLocked()
	if mr.err == nil && mr.tag != "" {
		amneziaUpstreamCache.ModuleTag = mr.tag
	}
	if tr.err == nil && tr.tag != "" {
		amneziaUpstreamCache.ToolsTag = tr.tag
	}
	if mr.err == nil || tr.err == nil {
		amneziaUpstreamCache.Checked = time.Now()
	}
	modTag = amneziaUpstreamCache.ModuleTag
	toolsTag = amneziaUpstreamCache.ToolsTag
	amneziaUpstreamMu.Unlock()
	return
}

// readAmneziaTagFile читает сохранённый тег установленного компонента.
func readAmneziaTagFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func writeAmneziaTagFile(path, tag string) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err == nil {
		_ = os.WriteFile(path, []byte(tag+"\n"), 0644)
	}
}

// resetAmneziaUpdatesCache сбрасывает кэш (для тестов).
func resetAmneziaUpdatesCache() {
	amneziaUpstreamMu.Lock()
	amneziaUpstreamLoaded = true // не читать файл с диска в тестах
	amneziaUpstreamCache = amneziaUpstreamState{}
	amneziaUpstreamRefreshing = false
	amneziaUpstreamMu.Unlock()
}
