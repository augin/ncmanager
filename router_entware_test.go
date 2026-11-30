package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestEntwareInstalled(t *testing.T) {
	tests := []struct {
		name     string
		show     string
		cfg      string
		expected bool
	}{
		{
			name:     "нет данных",
			show:     "",
			cfg:      "",
			expected: false,
		},
		{
			name:     "show: установлен явно",
			show:     `{"installed":true}`,
			cfg:      "",
			expected: true,
		},
		{
			name:     "show: не установлен",
			show:     `{"installed":false}`,
			cfg:      `{"disk":"","initrc":""}`,
			expected: false,
		},
		{
			name:     "show: status=installed",
			show:     `{"opkg":{"status":"installed"}}`,
			cfg:      "",
			expected: true,
		},
		{
			name:     "конфиг: диск и initrc после установки",
			show:     "",
			cfg:      `{"disk":"storage:/","initrc":"/opt/etc/init.d/rc.unslung"}`,
			expected: true,
		},
		{
			name:     "конфиг с обёрткой узла",
			show:     "",
			cfg:      `{"opkg":{"disk":"storage:/","initrc":"/opt/etc/init.d/rc.unslung"}}`,
			expected: true,
		},
		{
			name:     "конфиг: диск задан, но initrc ещё не настроен",
			show:     "",
			cfg:      `{"disk":"storage:/"}`,
			expected: false,
		},
		{
			name:     "конфиг: initrc остался значением по умолчанию",
			show:     "",
			cfg:      `{"disk":"storage:/","initrc":"/opt/etc/initrc"}`,
			expected: false,
		},
		{
			name:     "конфиг: пустой диск",
			show:     "",
			cfg:      `{"disk":"","initrc":"/opt/etc/init.d/rc.unslung"}`,
			expected: false,
		},
		{
			name:     "конфиг: диск задан только пробелами",
			show:     "",
			cfg:      `{"disk":"   ","initrc":"/opt/etc/init.d/rc.unslung"}`,
			expected: false,
		},
		{
			name:     "не-JSON",
			show:     "<html></html>",
			cfg:      "oops",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := entwareInstalled([]byte(tt.show), []byte(tt.cfg))
			if got != tt.expected {
				t.Errorf("entwareInstalled(%q, %q) = %v, want %v", tt.show, tt.cfg, got, tt.expected)
			}
		})
	}
}

func TestRouterSSHHost(t *testing.T) {
	tests := []struct {
		domain   string
		expected string
	}{
		{"192.168.1.1", "192.168.1.1"},
		{"router.local", "router.local"},
		{"https://router.local", "router.local"},
		{"http://192.168.1.1:8080", "192.168.1.1"},
		{"https://router.local/", "router.local"},
		{"router.local/admin", "router.local"},
		{"  https://router.local  ", "router.local"},
		{"[::1]:8080", "::1"},
	}

	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			if got := routerSSHHost(tt.domain); got != tt.expected {
				t.Errorf("routerSSHHost(%q) = %q, want %q", tt.domain, got, tt.expected)
			}
		})
	}
}

func TestJSONFindDeep(t *testing.T) {
	v := jsonParse([]byte(`{"opkg":{"disk":"storage:/","nested":{"installed":true}},"list":[{"state":"installed"}]}`))

	if val, ok := jsonFindDeep(v, "disk"); !ok || val != "storage:/" {
		t.Errorf("disk = %v, %v; want storage:/, true", val, ok)
	}
	if val, ok := jsonFindDeep(v, "installed"); !ok || val != true {
		t.Errorf("installed = %v, %v; want true, true", val, ok)
	}
	if val, ok := jsonFindDeep(v, "state"); !ok || val != "installed" {
		t.Errorf("state = %v, %v; want installed, true", val, ok)
	}
	if _, ok := jsonFindDeep(v, "missing"); ok {
		t.Error("missing key found, want not found")
	}
	if _, ok := jsonFindDeep(nil, "disk"); ok {
		t.Error("nil tree returned a match")
	}
}

func TestEntwareInstallerForArch(t *testing.T) {
	tests := []struct {
		arch     string
		expected string
		wantErr  bool
	}{
		{arch: "aarch64", expected: "https://bin.entware.net/aarch64-k3.10/installer/aarch64-installer.tar.gz"},
		{arch: "mips", expected: "https://bin.entware.net/mipssf-k3.4/installer/mips-installer.tar.gz"},
		{arch: "mipsel", expected: "https://bin.entware.net/mipselsf-k3.4/installer/mipsel-installer.tar.gz"},
		// Старая прошивка без поля arch — mipsel как самый распространённый.
		{arch: "", expected: "https://bin.entware.net/mipselsf-k3.4/installer/mipsel-installer.tar.gz"},
		{arch: " MIPSEL ", expected: "https://bin.entware.net/mipselsf-k3.4/installer/mipsel-installer.tar.gz"},
		{arch: "riscv", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.arch, func(t *testing.T) {
			got, err := entwareInstallerForArch(tt.arch)
			if tt.wantErr {
				if err == nil {
					t.Errorf("entwareInstallerForArch(%q) error = nil, want error", tt.arch)
				}
				return
			}
			if err != nil {
				t.Fatalf("entwareInstallerForArch(%q) unexpected error: %v", tt.arch, err)
			}
			if got != tt.expected {
				t.Errorf("entwareInstallerForArch(%q) = %q, want %q", tt.arch, got, tt.expected)
			}
		})
	}
}

func TestEntwareRouterLog(t *testing.T) {
	interesting := []string{
		`I [Aug 26] installer: [1/5] Начало установки системы пакетов "Entware"...`,
		`I [Aug 26] ndm: Opkg::Manager: disk is set to: storage:/.`,
		`I [Aug 26] npkg: inflating "mipsel-installer.tar.gz".`,
	}
	for _, line := range interesting {
		if !entwareRouterLogLine(line) {
			t.Errorf("entwareRouterLogLine(%q) = false, want true", line)
		}
	}
	if entwareRouterLogLine("I [Aug 26] Dhcp::Client: DHCP server is not responding.") {
		t.Error("unrelated log line classified as install line")
	}

	failed := []string{
		`installer: Critical error: Продолжение установки невозможно!`,
		`ndm: Opkg::Manager: /opt/etc/init.d/doinstall: exit code 1.`,
		`installer: Выход из установки.`,
	}
	for _, line := range failed {
		if !entwareRouterLogFailed(line) {
			t.Errorf("entwareRouterLogFailed(%q) = false, want true", line)
		}
	}
	ok := []string{
		`installer: [5/5] Установка системы пакетов "Entware" завершена!`,
		`ndm: Opkg::Manager: /opt/etc/init.d/doinstall: exit code 0.`,
	}
	for _, line := range ok {
		if entwareRouterLogFailed(line) {
			t.Errorf("entwareRouterLogFailed(%q) = true, want false", line)
		}
	}
}

func TestDoubleQuote(t *testing.T) {
	tests := []struct {
		in       string
		expected string
	}{
		{"simple", `"simple"`},
		{"a$b", `"a\$b"`},
		{"say \"hi\"", `"say \"hi\""`},
		{"back\\slash", `"back\\slash"`},
		{"`cmd`", "\"\\`cmd\\`\""},
	}

	for _, tt := range tests {
		if got := doubleQuote(tt.in); got != tt.expected {
			t.Errorf("doubleQuote(%q) = %q, want %q", tt.in, got, tt.expected)
		}
	}
}

func TestEntwarePasswordOneLine(t *testing.T) {
	script := entwarePasswordOneLine(`p@ss$HOME "x"`)

	if strings.Contains(script, "\n") {
		t.Error("one-liner contains a newline — CLI-команда не умеет переносов")
	}
	// Обычный пароль не должен привносить одинарных кавычек: скрипт
	// заворачивается в exec sh '…'.
	if strings.Contains(script, "'") {
		t.Errorf("one-liner contains a single quote: %s", script)
	}
	for _, want := range []string{"PW=", "/opt/bin/passwd", "/opt/etc/passwd", "/opt/bin/busybox cryptpw", "method=", "verified=", "no-method-available"} {
		if !strings.Contains(script, want) {
			t.Errorf("one-liner misses %q", want)
		}
	}
	if !strings.Contains(script, `PW="p@ss\$HOME \"x\""`) {
		t.Errorf("password is not escaped for double quotes: %s", script)
	}

	// Пароль с одинарной кавычкой: сам скрипт остаётся корректным (sh -n
	// проверяется отдельно), а формы exec sh '…' отбрасывает вызывающий код.
	quoted := entwarePasswordOneLine(`p@ss'w0rd`)
	if !strings.Contains(quoted, "'") {
		t.Error("password with a single quote must survive into the script")
	}
}

func TestEntwarePasswordOneLineSyntax(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	script := entwarePasswordOneLine(`tricky'pass$1\2"3`)

	f := filepath.Join(t.TempDir(), "entware-pw.sh")
	if err := os.WriteFile(f, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", "-n", f).CombinedOutput()
	if err != nil {
		t.Fatalf("sh -n failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}

func TestEntwarePasswordMethod(t *testing.T) {
	if got := entwarePasswordMethod("что-то\nmethod=chpasswd\nготово"); got != "chpasswd" {
		t.Errorf("got %q, want chpasswd", got)
	}
	if got := entwarePasswordMethod("method=cryptpw"); got != "cryptpw" {
		t.Errorf("got %q, want cryptpw", got)
	}
	// «method=passwd» не должен срабатывать на «method=chpasswd».
	if got := entwarePasswordMethod("method=chpasswd"); got != "chpasswd" {
		t.Errorf("got %q, want chpasswd", got)
	}
	if got := entwarePasswordMethod("no-method-available"); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}

func TestEntwareInterpretPassword(t *testing.T) {
	const addr = "127.0.0.1:222" // соединение отклоняется мгновенно

	// Скрипт выполнился, но менять нечем — дальше бессмысленно.
	if res := entwareInterpretPassword("no-method-available", "rci exec", addr, "pw"); !res.fatal || res.done {
		t.Errorf("fatal case: %+v", res)
	}

	// Подтверждение хэшем на роутере — успех даже без SSH.
	res := entwareInterpretPassword("method=passwd verified=yes", "rci exec", addr, "pw")
	if !res.done || res.fatal {
		t.Errorf("verified=yes case: %+v", res)
	}
	if !strings.Contains(res.method, "rci exec") || !strings.Contains(res.method, "по хэшу") {
		t.Errorf("method label = %q", res.method)
	}

	// Хэш не изменился — пробуем другой способ.
	if res := entwareInterpretPassword("method=passwd verified=no", "rci exec", addr, "pw"); !res.retry || res.done {
		t.Errorf("verified=no case: %+v", res)
	}

	// Маркеров проверки нет, SSH недоступен — считаем смену подтверждённой
	// по method= (другой возможности проверить нет).
	res = entwareInterpretPassword("method=cryptpw", "rci exec", addr, "pw")
	if !res.done {
		t.Errorf("no-markers case: %+v", res)
	}
	if !strings.Contains(res.method, "без проверки входом") {
		t.Errorf("method label = %q", res.method)
	}
}

func TestEntwareExecShVariants(t *testing.T) {
	script := entwarePasswordOneLine("secret")
	variants := entwareExecShVariants(script)
	if len(variants) < 3 {
		t.Fatalf("got %d variants, want at least 3", len(variants))
	}

	// Основной вариант: POST /rci/ с {"exec":{"path":"sh","arg1":"-c","arg2":…}}
	// — ровно CLI-синтаксис exec {path} [{arg1} [{arg2}]], без кавычек.
	if variants[0].path != "" {
		t.Errorf("first variant posts to %q, want /rci/", variants[0].path)
	}
	b, err := json.Marshal(variants[0].payload)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{`"exec"`, `"path":"sh"`, `"arg1":"-c"`, `"arg2":`} {
		if !strings.Contains(got, want) {
			t.Errorf("payload misses %s: %s", want, got)
		}
	}
	if !strings.Contains(got, "/opt/bin/passwd") {
		t.Errorf("script did not reach arg2: %s", got)
	}

	// Вариант с отдельным ресурсом /rci/exec.
	if variants[1].path != "/exec" {
		t.Errorf("second variant posts to %q, want /exec", variants[1].path)
	}
}

func TestRciPostTo(t *testing.T) {
	var gotPath, gotCT, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	if _, status, err := rciPostTo(srv.Client(), srv.URL, "/exec", map[string]any{"path": "sh"}); err != nil || status != http.StatusOK {
		t.Fatalf("rciPostTo: status=%d err=%v", status, err)
	}
	if gotPath != "/rci/exec" {
		t.Errorf("path = %q, want /rci/exec", gotPath)
	}
	if gotCT != "application/json" {
		t.Errorf("content-type = %q, want application/json", gotCT)
	}
	if !strings.Contains(gotBody, `"path":"sh"`) {
		t.Errorf("body = %q", gotBody)
	}

	if _, _, err := rciPostTo(srv.Client(), srv.URL, "", map[string]any{"exec": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/rci/" {
		t.Errorf("path = %q, want /rci/", gotPath)
	}
}

func TestEntwareExecShRCI(t *testing.T) {
	// Молчаливый no-op: пустые ответы — скрипт не выполнялся.
	noop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer noop.Close()
	if _, ran := entwareExecShRCI(noop.Client(), noop.URL, "echo hi"); ran {
		t.Error("empty responses counted as executed")
	}

	// Ошибка роутера — тоже не выполнение.
	failure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":[{"status":"error","message":"no such command"}]}`))
	}))
	defer failure.Close()
	if _, ran := entwareExecShRCI(failure.Client(), failure.URL, "echo hi"); ran {
		t.Error("error response counted as executed")
	}

	// Вывод команды — скрипт выполнялся.
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":[{"status":"message","message":"method=chpasswd"}]}`))
	}))
	defer ok.Close()
	out, ran := entwareExecShRCI(ok.Client(), ok.URL, "echo hi")
	if !ran {
		t.Fatal("output response not recognised as executed")
	}
	if entwarePasswordMethod(out) != "chpasswd" {
		t.Errorf("method = %q, want chpasswd", entwarePasswordMethod(out))
	}
}
