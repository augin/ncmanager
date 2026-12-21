package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompareAmneziaVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v3.1.20261113-02", "v3.1.20261113", 1},
		{"3.1.20260812", "1.0.20260618-2", 1},
		{"1.0.20260618-2", "1.0.20260618", 1},
		{"3.1.20261113", "3.1.20261113", 0},
		{"v3.1.20261113", "3.1.20261113", 0},
		{"1.0.0", "3.1.20260812", -1},
		{"1.0.20260611", "3.1.20261113-02", -1},
	}
	for _, tc := range cases {
		if got := compareAmneziaVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compare(%q,%q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if got := compareAmneziaVersions("dev", "1.0.0"); got != 0 {
		t.Errorf("compare(dev,1.0.0) = %d, want 0", got)
	}
	if amneziaUpdateAvailable("dev", "3.1.20261113") {
		t.Error("нечисловая установленная версия не должна давать обновление")
	}
}

func TestAmneziaInstalledToolsVersion(t *testing.T) {
	cases := map[string]string{
		"amneziawg-tools v1.0.20260618-2 - https://amnezia.org": "1.0.20260618-2",
		"awg 3.1.20260812":                "3.1.20260812",
		"amneziawg-tools V3.1.20260812\n": "3.1.20260812",
		"":                                "",
		"garbage output":                  "",
	}
	for in, want := range cases {
		if got := amneziaInstalledToolsVersion(in); got != want {
			t.Errorf("amneziaInstalledToolsVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLatestAmneziaTagFromLsRemote(t *testing.T) {
	out := []byte(`1111111111111111111111111111111111111111	refs/tags/v3.1.20261113
2222222222222222222222222222222222222222	refs/tags/v3.1.20261113-02
3333333333333333333333333333333333333333	refs/tags/v0.0.1-kmod
4444444444444444444444444444444444444444	refs/tags/v3.1.20260906
5555555555555555555555555555555555555555	refs/tags/v3.0.20260805
`)
	if got := latestAmneziaTagFromLsRemote(out); got != "v3.1.20261113-02" {
		t.Errorf("latest = %q, want v3.1.20261113-02", got)
	}
	if got := latestAmneziaTagFromLsRemote([]byte("no tags")); got != "" {
		t.Errorf("latest(no tags) = %q, want пусто", got)
	}
}

func TestFetchLatestAmneziaTagUsesLsRemote(t *testing.T) {
	old := amneziaGitLsRemote
	defer func() { amneziaGitLsRemote = old }()
	amneziaGitLsRemote = func(repo string) ([]byte, error) {
		if !strings.Contains(repo, "amneziawg-tools") {
			t.Errorf("неожиданный repo: %s", repo)
		}
		return []byte("abc\trefs/tags/v3.1.20260812\n"), nil
	}
	got, err := fetchLatestAmneziaTag(amneziaToolsRepo)
	if err != nil {
		t.Fatalf("fetchLatestAmneziaTag: %v", err)
	}
	if got != "v3.1.20260812" {
		t.Errorf("tag = %q, want v3.1.20260812", got)
	}

	amneziaGitLsRemote = func(string) ([]byte, error) { return nil, fmt.Errorf("network down") }
	if _, err := fetchLatestAmneziaTag(amneziaModRepo); err == nil {
		t.Error("ожидали ошибку сети")
	}
}

// waitAmneziaRefreshDone ждёт завершения фонового обновления кэша тегов.
func waitAmneziaRefreshDone(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		amneziaUpstreamMu.Lock()
		done := !amneziaUpstreamRefreshing
		amneziaUpstreamMu.Unlock()
		if done {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("фоновое обновление тегов не завершилось")
}

func TestAmneziaUpstreamAsyncCache(t *testing.T) {
	oldRun, oldPath := amneziaGitLsRemote, amneziaUpstreamPath
	defer func() {
		amneziaGitLsRemote, amneziaUpstreamPath = oldRun, oldPath
		resetAmneziaUpdatesCache()
	}()
	resetAmneziaUpdatesCache()
	amneziaUpstreamPath = filepath.Join(t.TempDir(), "amnezia-upstream.json")

	var calls int64
	amneziaGitLsRemote = func(repo string) ([]byte, error) {
		atomic.AddInt64(&calls, 1)
		if strings.Contains(repo, "kernel-module") {
			return []byte("a\trefs/tags/v3.1.20261113\nb\trefs/tags/v3.1.20261113-02\n"), nil
		}
		return []byte("c\trefs/tags/v3.1.20260812\n"), nil
	}

	// Кэш пуст — get не блокируется, запускает фоновое обновление.
	mod, tools, errText, pending := amneziaUpstreamGet()
	if mod != "" || tools != "" {
		t.Fatalf("пустой кэш: (%q,%q)", mod, tools)
	}
	if !pending {
		t.Error("pending должен быть true на первом запуске")
	}
	if errText != "" {
		t.Errorf("errText = %q", errText)
	}
	waitAmneziaRefreshDone(t)
	if got := atomic.LoadInt64(&calls); got != 2 {
		t.Fatalf("вызовов git ls-remote = %d, want 2", got)
	}

	mod, tools, errText, pending = amneziaUpstreamGet()
	if mod != "v3.1.20261113-02" || tools != "v3.1.20260812" || errText != "" || pending {
		t.Fatalf("после обновления: mod=%q tools=%q err=%q pending=%v", mod, tools, errText, pending)
	}
	// Свежий кэш — повторного вызова git нет.
	if _, _, _, _ = amneziaUpstreamGet(); atomic.LoadInt64(&calls) != 2 {
		t.Errorf("лишний вызов git ls-remote: %d", atomic.LoadInt64(&calls))
	}
	// Успешный кэш сохраняется на диск.
	b, err := os.ReadFile(amneziaUpstreamPath)
	if err != nil || !strings.Contains(string(b), "v3.1.20261113-02") {
		t.Errorf("файл кэша: err=%v body=%s", err, b)
	}
}

func TestAmneziaUpstreamPartialError(t *testing.T) {
	oldRun, oldPath := amneziaGitLsRemote, amneziaUpstreamPath
	defer func() {
		amneziaGitLsRemote, amneziaUpstreamPath = oldRun, oldPath
		resetAmneziaUpdatesCache()
	}()
	resetAmneziaUpdatesCache()
	amneziaUpstreamPath = filepath.Join(t.TempDir(), "amnezia-upstream.json")

	amneziaGitLsRemote = func(repo string) ([]byte, error) {
		if strings.Contains(repo, "kernel-module") {
			return nil, fmt.Errorf("network down")
		}
		return []byte("c\trefs/tags/v3.1.20260812\n"), nil
	}
	amneziaUpstreamRefresh()

	mod, tools, errText, _ := amneziaUpstreamGet()
	if mod != "" || tools != "v3.1.20260812" {
		t.Errorf("частичный результат: mod=%q tools=%q", mod, tools)
	}
	if !strings.Contains(errText, "модуль") || !strings.Contains(errText, "network down") {
		t.Errorf("errText = %q, want ошибку модуля", errText)
	}
}

func TestAmneziaResolveInstallTags(t *testing.T) {
	oldRun, oldPath := amneziaGitLsRemote, amneziaUpstreamPath
	defer func() {
		amneziaGitLsRemote, amneziaUpstreamPath = oldRun, oldPath
		resetAmneziaUpdatesCache()
	}()
	resetAmneziaUpdatesCache()
	amneziaUpstreamPath = filepath.Join(t.TempDir(), "amnezia-upstream.json")

	amneziaGitLsRemote = func(repo string) ([]byte, error) {
		if strings.Contains(repo, "kernel-module") {
			return []byte("a\trefs/tags/v3.1.20261113-02\n"), nil
		}
		return []byte("c\trefs/tags/v3.1.20260812\n"), nil
	}
	mod, tools := amneziaResolveInstallTags()
	if mod != "v3.1.20261113-02" || tools != "v3.1.20260812" {
		t.Errorf("install tags = (%q, %q)", mod, tools)
	}
}
