package main

import (
	"net/http"
	"sync"
	"time"
)

// routerSessionTTL — сколько живёт переиспользуемая сессия роутера без
// активности. Сессия NDMS скользящая (300 секунд) и продлевается каждым
// запросом, поэтому активные проверки держат её живой.
const routerSessionTTL = 4 * time.Minute

type routerSessionEntry struct {
	client  *http.Client
	baseURL string
	ts      time.Time // последнее использование
}

var (
	routerSessionsMu sync.Mutex
	routerSessions   = map[string]*routerSessionEntry{}
	// routerLoginMu сериализует логин по конкретному пиру: две кнопки
	// (Entware и firc) проверяются параллельно и не должны логиниться дважды.
	routerLoginMu sync.Map // peerID -> *sync.Mutex
)

// routerSession возвращает сессию роутера пира, логинясь при необходимости.
//
// Раньше каждая проверка статуса делала свежий логин (GET + POST /auth): на
// медленном пути это 10–150 секунд на кнопку, а повторные логины подряд
// триггерят на роутере защиту от перебора — из-за чего кнопки и «висели».
func routerSession(peer *Peer) (*http.Client, string, error) {
	muAny, _ := routerLoginMu.LoadOrStore(peer.ID, &sync.Mutex{})
	mu := muAny.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()

	routerSessionsMu.Lock()
	if e := routerSessions[peer.ID]; e != nil && time.Since(e.ts) < routerSessionTTL {
		e.ts = time.Now() // скользящее окно — как у самой сессии NDMS
		client, baseURL := e.client, e.baseURL
		routerSessionsMu.Unlock()
		return client, baseURL, nil
	}
	routerSessionsMu.Unlock()

	client, baseURL, err := keeneticSetupClient(peer.RouterDomain, peer.RouterLogin, peer.RouterPassword)
	if err != nil {
		return nil, "", err
	}
	routerSessionsMu.Lock()
	routerSessions[peer.ID] = &routerSessionEntry{client: client, baseURL: baseURL, ts: time.Now()}
	routerSessionsMu.Unlock()
	return client, baseURL, nil
}
