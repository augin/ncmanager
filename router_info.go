package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	routerCacheTTLUnavailable = 1 * time.Minute
)

// routerCacheTTLSeconds хранит TTL кэша сведений о роутере. Меняется при
// перезагрузке конфигурации (HTTP-хендлер), читается в горутинах обработчиков,
// поэтому доступ только через atomic.
var routerCacheTTLSeconds atomic.Int64

func init() {
	routerCacheTTLSeconds.Store(900)
}

func routerCacheTTL() time.Duration {
	return time.Duration(routerCacheTTLSeconds.Load()) * time.Second
}

// setRouterCacheTTLSeconds обновляет TTL (значения <= 0 игнорируются,
// как и в исходном коде).
func setRouterCacheTTLSeconds(seconds int) {
	if seconds > 0 {
		routerCacheTTLSeconds.Store(int64(seconds))
	}
}

type routerCacheEntry struct {
	available bool
	model     string
	version   string
	// errText — реальная причина недоступности (ошибка авторизации/RCI/сети),
	// чтобы статус показывал не общее «роутер недоступен», а что случилось.
	errText string
	ts      time.Time
}

var (
	routerCache   = make(map[string]*routerCacheEntry)
	routerCacheMu sync.RWMutex
)

func clearRouterCache(peerID string) {
	routerCacheMu.Lock()
	delete(routerCache, peerID)
	routerCacheMu.Unlock()
}

func (s *Server) getPeerRouterInfo(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 4 || parts[3] == "" {
		http.Error(w, "peer id required", http.StatusBadRequest)
		return
	}
	peerID := parts[3]

	peersCfg, _ := loadPeers()
	var peer *Peer
	for i := range peersCfg.Peers {
		if peersCfg.Peers[i].ID == peerID {
			peer = &peersCfg.Peers[i]
			break
		}
	}
	if peer == nil {
		http.Error(w, "peer not found", http.StatusNotFound)
		return
	}

	if peer.RouterDomain == "" || peer.RouterLogin == "" || peer.RouterPassword == "" {
		http.Error(w, "router credentials not configured", http.StatusBadRequest)
		return
	}

	httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		http.Error(w, "auth failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	model, version, err := s.getRouterInfo(httpClient, baseURL)
	if err != nil {
		http.Error(w, "get router info failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"model":   model,
		"version": version,
	})
}

func (s *Server) getRouterInfo(httpClient *http.Client, baseURL string) (model, version string, err error) {
	payload := map[string]any{"show": map[string]any{"version": true}}
	data, status, err := keeneticRciPost(httpClient, baseURL, payload)
	if err != nil {
		return "", "", fmt.Errorf("RCI failed: %v", err)
	}
	if status != http.StatusOK {
		return "", "", fmt.Errorf("RCI HTTP %d: %s", status, responseSnippet(data))
	}
	var resp struct {
		Show struct {
			Version struct {
				Model string `json:"model"`
				Title string `json:"title"`
			} `json:"version"`
		} `json:"show"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return "", "", err
	}
	return resp.Show.Version.Model, resp.Show.Version.Title, nil
}

func (s *Server) checkPeerRouter(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 4 || parts[3] == "" {
		http.Error(w, "peer id required", http.StatusBadRequest)
		return
	}
	peerID := parts[3]

	peersCfg, _ := loadPeers()
	var peer *Peer
	for i := range peersCfg.Peers {
		if peersCfg.Peers[i].ID == peerID {
			peer = &peersCfg.Peers[i]
			break
		}
	}
	if peer == nil {
		http.Error(w, "peer not found", http.StatusNotFound)
		return
	}

	if peer.RouterDomain == "" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"available": false, "model": "", "version": "",
			"error": "домен роутера не задан",
		})
		return
	}

	force := r.URL.Query().Get("force") == "1"
	routerCacheMu.RLock()
	entry, ok := routerCache[peerID]
	routerCacheMu.RUnlock()
	ttl := routerCacheTTL()
	if ok && !entry.available {
		ttl = routerCacheTTLUnavailable
	}
	if !force && ok && time.Since(entry.ts) < ttl {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"available": entry.available,
			"model":     entry.model,
			"version":   entry.version,
			"error":     entry.errText,
		})
		return
	}

	var available bool
	var model, version, errMsg string

	if peer.RouterLogin != "" && peer.RouterPassword != "" {
		httpClient, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
		if err != nil {
			available = false
			errMsg = err.Error()
		} else {
			m, v, err := s.getRouterInfo(httpClient, baseURL)
			if err != nil {
				available = false
				errMsg = err.Error()
			} else {
				available = true
				model = m
				version = v
			}
		}
	} else {
		available, errMsg = checkRouterHTTPAvailability(peer.RouterDomain)
	}

	routerCacheMu.Lock()
	routerCache[peerID] = &routerCacheEntry{
		available: available,
		model:     model,
		version:   version,
		errText:   errMsg,
		ts:        time.Now(),
	}
	routerCacheMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"available": available,
		"model":     model,
		"version":   version,
		"error":     errMsg,
	})
}

// checkRouterHTTPAvailability проверяет доступность веб-интерфейса роутера
// без учётных данных (проверка, когда логин/пароль не заданы). Возвращает
// также реальную причину недоступности — последнюю/сводную ошибку.
func checkRouterHTTPAvailability(domain string) (bool, string) {
	var errs []string
	for _, baseURL := range routerBaseURLs(domain) {
		client := &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		if strings.HasPrefix(baseURL, "https://") {
			client.Transport = newRouterTransport(true)
		} else {
			client.Transport = newRouterTransport(false)
		}
		resp, err := client.Get(baseURL + "/")
		if err == nil {
			resp.Body.Close()
			rememberRouterScheme(domain, strings.SplitN(baseURL, "://", 2)[0])
			return true, ""
		}
		errs = append(errs, fmt.Sprintf("%s: %v", baseURL, err))
	}
	if len(errs) == 0 {
		return false, "нет адресов для подключения"
	}
	return false, strings.Join(errs, "; ")
}
