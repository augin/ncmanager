package main

import (
	"strings"
	"testing"
)

// comp — короткий конструктор ComponentInfo для тестов.
func comp(desc string, installed bool) ComponentInfo {
	return ComponentInfo{Name: desc, Description: desc, Installed: installed}
}

// TestPlanComponentsAllInstalled: всё на месте — устанавливать нечего.
func TestPlanComponentsAllInstalled(t *testing.T) {
	components := map[string]ComponentInfo{
		"wireguard":                  comp("WireGuard", true),
		"dns-tls":                    comp("DoT", true),
		"opkg":                       comp("Поддержка открытых пакетов", true),
		"opkg-kmod-netfilter":        comp("Модули ядра подсистемы Netfilter", true),
		"opkg-kmod-netfilter-addons": comp("Xtables-addons", true),
		"opkg-kmod-fs":               comp("Модули ядра для поддержки файловых систем", true),
		"opkg-kmod-tc":               comp("Модули ядра подсистемы Traffic Control", true),
	}
	toInstall, msgs := planComponents(components)
	if len(toInstall) != 0 {
		t.Errorf("toInstall = %v, хотели пусто", toInstall)
	}
	if !strings.Contains(strings.Join(msgs, "\n"), "уже установлен") {
		t.Errorf("нет сообщений «уже установлен»: %v", msgs)
	}
}

// TestPlanComponentsOpkgMissing: недостающие компоненты OPKG попадают в
// установку вместе с основными.
func TestPlanComponentsOpkgMissing(t *testing.T) {
	components := map[string]ComponentInfo{
		"wireguard":                  comp("WireGuard", true),
		"dns-tls":                    comp("DoT", true),
		"opkg":                       comp("Поддержка открытых пакетов", true),
		"opkg-kmod-netfilter":        comp("Netfilter", true),
		"opkg-kmod-netfilter-addons": comp("Xtables-addons", true),
		"opkg-kmod-fs":               comp("Файловые системы", false),
		"opkg-kmod-tc":               comp("Traffic Control", false),
	}
	toInstall, _ := planComponents(components)
	want := []string{"opkg-kmod-fs", "opkg-kmod-tc"}
	if len(toInstall) != len(want) {
		t.Fatalf("toInstall = %v, want %v", toInstall, want)
	}
	for i, name := range want {
		if toInstall[i] != name {
			t.Errorf("toInstall[%d] = %q, want %q", i, toInstall[i], name)
		}
	}
}

// TestPlanComponentsOpkgUnavailable: компонентов OPKG нет в каталоге
// прошивки — их не добавляем в установку (иначе вся операция упадёт),
// но основной компонент, отсутствующий в каталоге, ставим по имени.
func TestPlanComponentsOpkgUnavailable(t *testing.T) {
	components := map[string]ComponentInfo{
		"wireguard": comp("WireGuard", true),
		"dns-tls":   comp("DoT", true),
		// opkg и все kmod отсутствуют в каталоге
	}
	toInstall, msgs := planComponents(components)
	if len(toInstall) != 0 {
		t.Errorf("toInstall = %v, хотели пусто (opkg-цели недоступны)", toInstall)
	}
	if n := strings.Count(strings.Join(msgs, "\n"), "недоступен в прошивке"); n != 5 {
		t.Errorf("сообщений «недоступен в прошивке» = %d, хотели 5: %v", n, msgs)
	}
}

// TestPlanComponentsRequiredMissing: отсутствующий в каталоге основной
// компонент ставится по имени — как было до опциональных OPKG-целей.
func TestPlanComponentsRequiredMissing(t *testing.T) {
	components := map[string]ComponentInfo{
		"opkg": comp("Поддержка открытых пакетов", true),
	}
	toInstall, msgs := planComponents(components)
	if len(toInstall) != 2 {
		t.Fatalf("toInstall = %v, хотели [wireguard dns-tls]", toInstall)
	}
	if toInstall[0] != "wireguard" || toInstall[1] != "dns-tls" {
		t.Errorf("toInstall = %v", toInstall)
	}
	if !strings.Contains(strings.Join(msgs, "\n"), "установка по имени") {
		t.Errorf("нет сообщения «установка по имени»: %v", msgs)
	}
}
