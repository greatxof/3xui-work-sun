package trusttunnel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultMetricsHTTPTimeout = 3 * time.Second
	loopbackMetricsScheme     = "http"
)

type ClientMetric struct {
	Username string  `json:"username"`
	IP       *string `json:"ip"`
	Sessions int     `json:"sessions"`
	Inbound  int64   `json:"inbound"`
	Outbound int64   `json:"outbound"`
}

func QueryClients(port int) ([]ClientMetric, error) {
	u := url.URL{
		Scheme: loopbackMetricsScheme,
		Host:   FormatHostPort(LoopbackIP(), port),
		Path:   "/clients",
	}
	return QueryClientsFromURL(u.String())
}

func QueryClientsFromURL(url string) ([]ClientMetric, error) {
	client := &http.Client{Timeout: defaultMetricsHTTPTimeout}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("trusttunnel: metrics /clients returned HTTP %d", resp.StatusCode)
	}
	var metrics []ClientMetric
	if err := json.NewDecoder(resp.Body).Decode(&metrics); err != nil {
		return nil, fmt.Errorf("trusttunnel: decode /clients: %w", err)
	}
	return metrics, nil
}

type counterSnapshot struct {
	inbound  int64
	outbound int64
}

type TrafficTracker struct {
	mu   sync.Mutex
	prev map[int]map[string]counterSnapshot
}

func NewTrafficTracker() *TrafficTracker {
	return &TrafficTracker{
		prev: make(map[int]map[string]counterSnapshot),
	}
}

func (t *TrafficTracker) ResetInbound(inboundID int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.prev, inboundID)
}

// ComputeDeltas computes non-negative traffic deltas from TrustTunnel /clients
// lifetime counters. In TrustTunnel metrics:
//   - inbound  = bytes uploaded by client (maps to Xray Up)
//   - outbound = bytes downloaded by client (maps to Xray Down)
//
// When a daemon restarts and counters reset (curr < prev), curr is treated as the
// fresh delta so no negative values are ever emitted.
func (t *TrafficTracker) ComputeDeltas(
	inboundID int,
	tag string,
	metrics []ClientMetric,
	usernameToEmail map[string]string,
) (InboundTrafficDelta, []ClientTrafficDelta, []string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	prevMap, ok := t.prev[inboundID]
	if !ok {
		prevMap = make(map[string]counterSnapshot)
		t.prev[inboundID] = prevMap
	}

	var totalUp, totalDown int64
	clientDeltas := make([]ClientTrafficDelta, 0, len(metrics))
	onlineEmails := make([]string, 0, len(metrics))
	seenOnline := make(map[string]struct{}, len(metrics))

	for _, m := range metrics {
		user := strings.TrimSpace(m.Username)
		if user == "" {
			continue
		}
		email := user
		if mapped, exists := usernameToEmail[strings.ToLower(user)]; exists && mapped != "" {
			email = mapped
		}

		currIn := maxInt64(m.Inbound, 0)
		currOut := maxInt64(m.Outbound, 0)
		prev, hadPrev := prevMap[user]

		var deltaUp, deltaDown int64
		if !hadPrev {
			deltaUp = currIn
			deltaDown = currOut
		} else {
			if currIn >= prev.inbound {
				deltaUp = currIn - prev.inbound
			} else {
				deltaUp = currIn
			}
			if currOut >= prev.outbound {
				deltaDown = currOut - prev.outbound
			} else {
				deltaDown = currOut
			}
		}
		prevMap[user] = counterSnapshot{inbound: currIn, outbound: currOut}

		if deltaUp > 0 || deltaDown > 0 {
			totalUp += deltaUp
			totalDown += deltaDown
			clientDeltas = append(clientDeltas, ClientTrafficDelta{
				Email:     email,
				InboundID: inboundID,
				Up:        deltaUp,
				Down:      deltaDown,
			})
		}
		if m.Sessions > 0 || deltaUp > 0 || deltaDown > 0 {
			if _, dup := seenOnline[email]; !dup {
				seenOnline[email] = struct{}{}
				onlineEmails = append(onlineEmails, email)
			}
		}
	}

	inDelta := InboundTrafficDelta{
		InboundID: inboundID,
		Tag:       tag,
		Up:        totalUp,
		Down:      totalDown,
	}
	return inDelta, clientDeltas, onlineEmails
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
