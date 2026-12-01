package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestBuildFircGroupsYAML: маршрут → группа firc, домен → namespace,
// подсеть → subnet/subnet6, enable сохраняется, id — стабильные 8 hex.
func TestBuildFircGroupsYAML(t *testing.T) {
	routes := []DnsRoute{
		{
			ID: "r1", Name: "YouTube", Enabled: true,
			Domains: []string{"YouTube.com", " ggPht.com ", ""},
			Subnets: []string{"31.13.24.0/21", "2001:db8::/32", ""},
		},
		{ID: "r2", Name: "Пустой", Enabled: false},
		{ID: "r3", Name: "Meta's: #1", Enabled: true, Domains: []string{"fb.com"}},
		{ID: "r4", Name: "Выключен", Enabled: false, Domains: []string{"off.example"}},
	}

	out, groups, rules := buildFircGroupsYAML(routes, "nwg0")
	if groups != 3 {
		t.Errorf("групп = %d, want 3 (маршрут без правил пропускается)", groups)
	}
	if rules != 6 {
		t.Errorf("правил = %d, want 6", rules)
	}

	for _, want := range []string{
		"configVersion: 0.7.0",
		"    interface: 'nwg0'",
		"    name: 'YouTube'",
		"    enable: true",
		"    name: 'Meta''s: #1'", // кавычка удваивается, # в кавычках не комментарий
		"        type: 'namespace'",
		"        rule: 'youtube.com'", // домен в нижнем регистре, без пробелов
		"        rule: 'ggpht.com'",
		"        type: 'subnet'",
		"        rule: '31.13.24.0/21'",
		"        type: 'subnet6'",
		"        rule: '2001:db8::/32'",
		"        enable: true",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("в YAML нет %q\nфайл:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Пустой") {
		t.Errorf("маршрут без правил попал в файл:\n%s", out)
	}
	// Второй маршрут выключен — enable: false у его группы.
	if !strings.Contains(out, "    enable: false") {
		t.Errorf("нет группы с enable: false:\n%s", out)
	}

	// id стабильны между запусками и уникальны в файле.
	out2, _, _ := buildFircGroupsYAML(routes, "nwg0")
	if out != out2 {
		t.Errorf("генерация нестабильна:\n%s\n---\n%s", out, out2)
	}
	ids := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "- id:") && !strings.HasPrefix(line, "id:") {
			continue
		}
		val := strings.Trim(strings.TrimPrefix(line, "- id:"), " '")
		val = strings.TrimPrefix(val, "id:")
		val = strings.Trim(val, " '")
		if len(val) != 8 {
			t.Errorf("id %q не 8 символов", val)
		}
		for _, c := range val {
			if !strings.ContainsRune("0123456789abcdef", c) {
				t.Errorf("id %q не hex", val)
			}
		}
		if ids[val] {
			t.Errorf("повторяющийся id %q", val)
		}
		ids[val] = true
	}
	if len(ids) != 9 { // 3 группы + 6 правил
		t.Errorf("всего id = %d, want 9", len(ids))
	}
}

// TestFircUploadFile — механизм заливки веб-панели: rci/put отдаёт порт,
// fui принимает multipart (port + Filedata), файл добирается до 100%.
func TestFircUploadFile(t *testing.T) {
	content := []byte("configVersion: 0.7.0\ngroups: []\n")
	var gotFile []byte
	var gotPort, gotFilename string

	mux := http.NewServeMux()
	mux.HandleFunc("/rci/put", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			var req struct {
				Filename string `json:"filename"`
				Size     int    `json:"size"`
			}
			json.Unmarshal(body, &req)
			gotFilename = req.Filename
			if req.Size != len(content) {
				t.Errorf("size = %d, want %d", req.Size, len(content))
			}
			fmt.Fprint(w, `{"port":{"direction":"in","port":"13062384744550946665"},"continued":true}`)
		case http.MethodGet:
			// Второй и последующие вызовы: файл скопирован.
			fmt.Fprintf(w, `{"progress":{"%s":"100"}}`, gotFilename)
		}
	})
	mux.HandleFunc("/fui", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("multipart: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotPort = r.FormValue("port")
		f, _, err := r.FormFile("Filedata")
		if err != nil {
			t.Errorf("Filedata: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotFile, _ = io.ReadAll(f)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	err := fircUploadFile(srv.Client(), srv.URL, "storage:/etc/firc/groups.yaml", content)
	if err != nil {
		t.Fatalf("заливка: %v", err)
	}
	if gotPort != "13062384744550946665" {
		t.Errorf("port = %q", gotPort)
	}
	if gotFilename != "storage:/etc/firc/groups.yaml" {
		t.Errorf("filename = %q", gotFilename)
	}
	if string(gotFile) != string(content) {
		t.Errorf("файл = %q, want %q", gotFile, content)
	}
}

// TestFircUploadFileNoPort: rci/put без port.port — ошибка, fui не зовётся.
func TestFircUploadFileNoPort(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rci/put", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"error":{"message":"nope"}}`)
	})
	mux.HandleFunc("/fui", func(w http.ResponseWriter, r *http.Request) {
		t.Error("fui не должен вызываться без порта")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if err := fircUploadFile(srv.Client(), srv.URL, "storage:/x", []byte("x")); err == nil {
		t.Errorf("ожидали ошибку без port.port")
	}
}

// TestFircResolveIface: имя из данных пира маппится в kernel-имя через
// system-name; единственный WireGuard находится автоматически.
func TestFircResolveIface(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/rci/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"interface":{"Wireguard0":{"description":"peer"}}}`)
			return
		}
		fmt.Fprint(w, `{"show":{"interface":{"system-name":"nwg0"}}}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Имя задано в данных пира.
	ndms, kernel, err := fircResolveIface(srv.Client(), srv.URL, &Peer{RouterIfName: "Wireguard0"})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if ndms != "Wireguard0" || kernel != "nwg0" {
		t.Errorf("ndms=%q kernel=%q", ndms, kernel)
	}

	// Имя не задано — единственный WireGuard.
	ndms, kernel, err = fircResolveIface(srv.Client(), srv.URL, &Peer{})
	if err != nil {
		t.Fatalf("resolve auto: %v", err)
	}
	if ndms != "Wireguard0" || kernel != "nwg0" {
		t.Errorf("auto: ndms=%q kernel=%q", ndms, kernel)
	}

	// Имя задано, но такого интерфейса нет — понятная ошибка.
	if _, _, err := fircResolveIface(srv.Client(), srv.URL, &Peer{RouterIfName: "Wireguard9"}); err == nil {
		t.Errorf("ожидали ошибку для несуществующего интерфейса")
	}
}
