package sub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

const (
	subAggregatorSettingKey = "subAggregatorSources"
	subAggregatorMaxBytes   = 2 << 20
	subAggregatorMaxSources = 32
)

// SubscriptionSource defines a remote subscription URL aggregated into unified panel feeds.
type SubscriptionSource struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	URL           string `json:"url"`
	CountryCode   string `json:"countryCode"`
	Enabled       bool   `json:"enabled"`
	TimeoutSec    int    `json:"timeoutSec"`
	CacheTTLSec   int    `json:"cacheTtlSec"`
	Priority      int    `json:"priority"`
	LastSuccessAt int64  `json:"lastSuccessAt"`
	LastError     string `json:"lastError"`
	LastNodeCount int    `json:"lastNodeCount"`
	CreatedAt     int64  `json:"createdAt"`
}

// SubAggregatorTestResult summarizes a live connectivity and parsing test for a source.
type SubAggregatorTestResult struct {
	OK         bool     `json:"ok"`
	NodeCount  int      `json:"nodeCount"`
	Format     string   `json:"format"`
	SampleNames []string `json:"sampleNames"`
	Error      string   `json:"error,omitempty"`
}

type subAggCacheEntry struct {
	rawURIs      []string
	clashProxies []map[string]any
	format       string
	fetchedAt    time.Time
	lastError    string
}

type subAggInflight struct {
	wg  sync.WaitGroup
	res *subAggCacheEntry
	err error
}

// SubAggregator fetches, validates, caches, and normalizes remote VPS subscriptions.
type SubAggregator struct {
	mu           sync.Mutex
	cache        map[string]*subAggCacheEntry
	inflight     map[string]*subAggInflight
	memSources   []SubscriptionSource
	persistDB    bool
	now          func() time.Time
	clientFactory func(timeout time.Duration) *http.Client
	urlValidator func(ctx context.Context, rawURL string) error
}

var DefaultSubAggregator = NewSubAggregator(true)

// NewSubAggregator creates a subscription aggregator manager.
func NewSubAggregator(persistDB bool) *SubAggregator {
	return &SubAggregator{
		cache:      map[string]*subAggCacheEntry{},
		inflight:   map[string]*subAggInflight{},
		persistDB:  persistDB,
		now:        time.Now,
		clientFactory: func(timeout time.Duration) *http.Client {
			return newSSRFSafeHTTPSClient(timeout)
		},
		urlValidator: ValidateSSRFHTTPSURL,
	}
}

func generateSourceID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("src-%d", time.Now().UnixNano())
	}
	return "src-" + hex.EncodeToString(buf)
}

// NormalizeSource validates and clamps source parameters.
func NormalizeSource(src *SubscriptionSource) error {
	if src == nil {
		return errors.New("source is required")
	}
	src.ID = strings.TrimSpace(src.ID)
	src.Name = strings.TrimSpace(src.Name)
	src.URL = strings.TrimSpace(src.URL)
	src.CountryCode = strings.ToUpper(strings.TrimSpace(src.CountryCode))
	if len(src.CountryCode) > 2 {
		src.CountryCode = src.CountryCode[:2]
	}
	if src.URL == "" {
		return errors.New("subscription URL is required")
	}
	parsed, err := url.Parse(src.URL)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || strings.TrimSpace(parsed.Hostname()) == "" {
		return errors.New("subscription URL must use https:// with a valid host")
	}
	if src.Name == "" {
		src.Name = parsed.Hostname()
	}
	if src.TimeoutSec <= 0 {
		src.TimeoutSec = 5
	} else if src.TimeoutSec < 2 {
		src.TimeoutSec = 2
	} else if src.TimeoutSec > 15 {
		src.TimeoutSec = 15
	}
	if src.CacheTTLSec <= 0 {
		src.CacheTTLSec = 300
	} else if src.CacheTTLSec < 30 {
		src.CacheTTLSec = 30
	} else if src.CacheTTLSec > 86400 {
		src.CacheTTLSec = 86400
	}
	return nil
}

// ListSources returns configured external subscription sources ordered by Priority then CreatedAt.
func (a *SubAggregator) ListSources() []SubscriptionSource {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.loadSourcesLocked()
}

func (a *SubAggregator) loadSourcesLocked() []SubscriptionSource {
	var sources []SubscriptionSource
	if a.persistDB && database.GetDB() != nil {
		if raw, err := (&service.SettingService{}).GetSettingValue(subAggregatorSettingKey); err == nil && strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &sources)
		}
	} else if len(a.memSources) > 0 {
		sources = make([]SubscriptionSource, len(a.memSources))
		copy(sources, a.memSources)
	}
	for i := range sources {
		if entry, ok := a.cache[sources[i].ID]; ok {
			if entry.lastError != "" {
				sources[i].LastError = entry.lastError
			}
			if !entry.fetchedAt.IsZero() && (len(entry.rawURIs) > 0 || len(entry.clashProxies) > 0) {
				sources[i].LastSuccessAt = entry.fetchedAt.Unix()
				sources[i].LastNodeCount = maxInt(len(entry.rawURIs), len(entry.clashProxies))
			}
		}
	}
	sort.SliceStable(sources, func(i, j int) bool {
		if sources[i].Priority != sources[j].Priority {
			return sources[i].Priority < sources[j].Priority
		}
		return sources[i].CreatedAt < sources[j].CreatedAt
	})
	return sources
}

func (a *SubAggregator) saveSourcesLocked(sources []SubscriptionSource) error {
	a.memSources = make([]SubscriptionSource, len(sources))
	copy(a.memSources, sources)
	if !a.persistDB || database.GetDB() == nil {
		return nil
	}
	raw, err := json.Marshal(sources)
	if err != nil {
		return err
	}
	return (&service.SettingService{}).SaveSettingValue(subAggregatorSettingKey, string(raw))
}

// AddSource validates SSRF rules, assigns an ID, and saves a new subscription source.
func (a *SubAggregator) AddSource(ctx context.Context, src SubscriptionSource) (SubscriptionSource, error) {
	if err := NormalizeSource(&src); err != nil {
		return src, err
	}
	validator := a.urlValidator
	if validator == nil {
		validator = ValidateSSRFHTTPSURL
	}
	if err := validator(ctx, src.URL); err != nil {
		return src, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	sources := a.loadSourcesLocked()
	if len(sources) >= subAggregatorMaxSources {
		return src, fmt.Errorf("maximum of %d subscription sources reached", subAggregatorMaxSources)
	}
	if src.ID == "" {
		src.ID = generateSourceID()
	}
	if src.CreatedAt == 0 {
		src.CreatedAt = a.now().Unix()
	}
	for _, existing := range sources {
		if existing.ID == src.ID {
			return src, fmt.Errorf("duplicate source id %s", src.ID)
		}
	}
	sources = append(sources, src)
	if err := a.saveSourcesLocked(sources); err != nil {
		return src, err
	}
	return src, nil
}

// UpdateSource updates an existing subscription source by ID.
func (a *SubAggregator) UpdateSource(ctx context.Context, id string, patch SubscriptionSource) (SubscriptionSource, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return patch, errors.New("source id is required")
	}
	patch.ID = id
	if err := NormalizeSource(&patch); err != nil {
		return patch, err
	}
	validator := a.urlValidator
	if validator == nil {
		validator = ValidateSSRFHTTPSURL
	}
	if err := validator(ctx, patch.URL); err != nil {
		return patch, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	sources := a.loadSourcesLocked()
	idx := -1
	for i := range sources {
		if sources[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return patch, fmt.Errorf("subscription source %q not found", id)
	}
	patch.CreatedAt = sources[idx].CreatedAt
	patch.LastSuccessAt = sources[idx].LastSuccessAt
	patch.LastNodeCount = sources[idx].LastNodeCount
	patch.LastError = sources[idx].LastError
	sources[idx] = patch
	delete(a.cache, id)
	if err := a.saveSourcesLocked(sources); err != nil {
		return patch, err
	}
	return patch, nil
}

// DeleteSource deletes a source by ID.
func (a *SubAggregator) DeleteSource(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("source id is required")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	sources := a.loadSourcesLocked()
	filtered := make([]SubscriptionSource, 0, len(sources))
	found := false
	for _, src := range sources {
		if src.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, src)
	}
	if !found {
		return fmt.Errorf("subscription source %q not found", id)
	}
	delete(a.cache, id)
	return a.saveSourcesLocked(filtered)
}

// TestSource runs a live fetch and parse check against a configured source ID without failing callers.
func (a *SubAggregator) TestSource(ctx context.Context, id string) SubAggregatorTestResult {
	a.mu.Lock()
	sources := a.loadSourcesLocked()
	var target *SubscriptionSource
	for i := range sources {
		if sources[i].ID == strings.TrimSpace(id) {
			copySrc := sources[i]
			target = &copySrc
			break
		}
	}
	a.mu.Unlock()
	if target == nil {
		return SubAggregatorTestResult{OK: false, Error: "source not found"}
	}

	entry, err := a.fetchAndParse(ctx, *target)
	if err != nil {
		return SubAggregatorTestResult{OK: false, Error: err.Error()}
	}
	a.mu.Lock()
	a.cache[target.ID] = entry
	a.updateSourceStatusLocked(target.ID, entry, "")
	a.mu.Unlock()

	names := make([]string, 0, 5)
	for _, p := range entry.clashProxies {
		if name, _ := p["name"].(string); name != "" {
			names = append(names, name)
		}
		if len(names) >= 5 {
			break
		}
	}
	if len(names) == 0 {
		for _, uri := range entry.rawURIs {
			if name := linkDisplayName(uri); name != "" {
				names = append(names, name)
			}
			if len(names) >= 5 {
				break
			}
		}
	}
	return SubAggregatorTestResult{
		OK:          true,
		NodeCount:   maxInt(len(entry.rawURIs), len(entry.clashProxies)),
		Format:      entry.format,
		SampleNames: names,
	}
}

// CollectActiveURIs returns aggregated share URIs from all enabled sources with deduplication.
func (a *SubAggregator) CollectActiveURIs(ctx context.Context) []string {
	entries := a.collectEnabledEntries(ctx)
	if len(entries) == 0 {
		return nil
	}
	seenNames := map[string]int{}
	out := make([]string, 0)
	for _, entry := range entries {
		for _, uri := range entry.rawURIs {
			if uri == "" {
				continue
			}
			baseName := linkDisplayName(uri)
			uniqueName := dedupAggregatedName(baseName, seenNames)
			if uniqueName != baseName && uniqueName != "" {
				uri = applyRemarkToLink(uri, uniqueName)
			}
			out = append(out, uri)
		}
	}
	return out
}

// CollectActiveClashProxies returns aggregated Clash proxy maps using ClashSvc for URI conversion.
func (a *SubAggregator) CollectActiveClashProxies(ctx context.Context, clashSvc *SubClashService) []map[string]any {
	entries := a.collectEnabledEntries(ctx)
	if len(entries) == 0 {
		return nil
	}
	out := make([]map[string]any, 0)
	for _, entry := range entries {
		if len(entry.clashProxies) > 0 {
			for _, proxy := range entry.clashProxies {
				cloned := cloneStringAnyMap(proxy)
				out = append(out, cloned)
			}
			continue
		}
		if clashSvc == nil {
			continue
		}
		for _, uri := range entry.rawURIs {
			name := linkDisplayName(uri)
			if proxy := clashSvc.clashProxyFromExternal(uri, name); proxy != nil {
				out = append(out, proxy)
			}
		}
	}
	return out
}

func (a *SubAggregator) collectEnabledEntries(ctx context.Context) []*subAggCacheEntry {
	sources := a.ListSources()
	enabled := make([]SubscriptionSource, 0, len(sources))
	for _, src := range sources {
		if src.Enabled {
			enabled = append(enabled, src)
		}
	}
	if len(enabled) == 0 {
		return nil
	}

	results := make([]*subAggCacheEntry, len(enabled))
	var wg sync.WaitGroup
	for idx, src := range enabled {
		wg.Add(1)
		go func(i int, source SubscriptionSource) {
			defer wg.Done()
			results[i] = a.getOrRefreshSource(ctx, source)
		}(idx, src)
	}
	wg.Wait()

	out := make([]*subAggCacheEntry, 0, len(results))
	for _, res := range results {
		if res != nil && (len(res.rawURIs) > 0 || len(res.clashProxies) > 0) {
			out = append(out, res)
		}
	}
	return out
}

func (a *SubAggregator) getOrRefreshSource(ctx context.Context, src SubscriptionSource) *subAggCacheEntry {
	now := a.now()
	ttl := time.Duration(src.CacheTTLSec) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	a.mu.Lock()
	cached := a.cache[src.ID]
	if cached != nil && now.Sub(cached.fetchedAt) < ttl {
		a.mu.Unlock()
		return cached
	}
	if flight, ok := a.inflight[src.ID]; ok {
		a.mu.Unlock()
		flight.wg.Wait()
		if flight.res != nil {
			return flight.res
		}
		return cached
	}
	flight := &subAggInflight{}
	flight.wg.Add(1)
	a.inflight[src.ID] = flight
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		delete(a.inflight, src.ID)
		a.mu.Unlock()
		flight.wg.Done()
	}()

	fresh, err := a.fetchAndParse(ctx, src)
	if err == nil && fresh != nil {
		a.mu.Lock()
		a.cache[src.ID] = fresh
		a.updateSourceStatusLocked(src.ID, fresh, "")
		a.mu.Unlock()
		flight.res = fresh
		return fresh
	}

	errText := "fetch failed"
	if err != nil {
		errText = err.Error()
	}
	a.mu.Lock()
	if cached != nil {
		cached.lastError = errText
	}
	a.updateSourceStatusLocked(src.ID, cached, errText)
	a.mu.Unlock()
	flight.err = err
	flight.res = cached
	return cached
}

func (a *SubAggregator) updateSourceStatusLocked(id string, entry *subAggCacheEntry, errText string) {
	sources := a.loadSourcesLocked()
	changed := false
	for i := range sources {
		if sources[i].ID != id {
			continue
		}
		if errText != "" {
			sources[i].LastError = errText
			changed = true
		} else if entry != nil {
			sources[i].LastError = ""
			sources[i].LastSuccessAt = entry.fetchedAt.Unix()
			sources[i].LastNodeCount = maxInt(len(entry.rawURIs), len(entry.clashProxies))
			changed = true
		}
	}
	if changed {
		_ = a.saveSourcesLocked(sources)
	}
}

func (a *SubAggregator) fetchAndParse(ctx context.Context, src SubscriptionSource) (*subAggCacheEntry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	validator := a.urlValidator
	if validator == nil {
		validator = ValidateSSRFHTTPSURL
	}
	if err := validator(ctx, src.URL); err != nil {
		return nil, err
	}
	timeout := time.Duration(src.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := a.clientFactory(timeout)
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, src.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "3xui-work-sun-aggregator/1.4")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, subAggregatorMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > subAggregatorMaxBytes {
		return nil, fmt.Errorf("response exceeds %d byte limit", subAggregatorMaxBytes)
	}
	return parseAggregatedBody(body, src, a.now())
}

func parseAggregatedBody(body []byte, src SubscriptionSource, fetchedAt time.Time) (*subAggCacheEntry, error) {
	flag := ""
	if src.CountryCode != "" {
		flag = service.CountryCodeToFlag(src.CountryCode)
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, errors.New("empty subscription response")
	}

	// Check Clash YAML proxies: block first.
	if proxies, ok := parseClashYAMLProxies(body); ok && len(proxies) > 0 {
		entry := &subAggCacheEntry{
			format:    "clash_yaml",
			fetchedAt: fetchedAt,
		}
		for idx, proxy := range proxies {
			rawName, _ := proxy["name"].(string)
			normName := normalizeAggregatedNodeName(flag, rawName, fmt.Sprintf("%s #%d", src.Name, idx+1))
			cloned := cloneStringAnyMap(proxy)
			cloned["name"] = normName
			entry.clashProxies = append(entry.clashProxies, cloned)
			if uri := clashProxyToURI(cloned); uri != "" {
				entry.rawURIs = append(entry.rawURIs, uri)
			}
		}
		if len(entry.clashProxies) == 0 {
			return nil, errors.New("no valid proxies parsed from Clash YAML")
		}
		return entry, nil
	}

	// Fallback to raw / base64 URI subscription lines.
	links := decodeSubscriptionBody(body)
	if len(links) == 0 {
		return nil, errors.New("no supported proxy URIs found in response")
	}
	entry := &subAggCacheEntry{
		format:    "uri_list",
		fetchedAt: fetchedAt,
	}
	for idx, rawLink := range links {
		baseName := linkDisplayName(rawLink)
		normName := normalizeAggregatedNodeName(flag, baseName, fmt.Sprintf("%s #%d", src.Name, idx+1))
		entry.rawURIs = append(entry.rawURIs, applyRemarkToLink(rawLink, normName))
	}
	return entry, nil
}

func parseClashYAMLProxies(body []byte) ([]map[string]any, bool) {
	if !strings.Contains(string(body), "proxies:") {
		return nil, false
	}
	var doc map[string]any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, false
	}
	rawProxies, ok := doc["proxies"].([]any)
	if !ok {
		return nil, false
	}
	out := make([]map[string]any, 0, len(rawProxies))
	for _, item := range rawProxies {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := m["type"].(string)
		server, _ := m["server"].(string)
		if strings.TrimSpace(typ) == "" || strings.TrimSpace(server) == "" {
			continue
		}
		out = append(out, m)
	}
	return out, true
}

func clashProxyToURI(proxy map[string]any) string {
	typ := strings.ToLower(strings.TrimSpace(stringField(proxy, "type")))
	server := strings.TrimSpace(stringField(proxy, "server"))
	port := intField(proxy, "port")
	name := strings.TrimSpace(stringField(proxy, "name"))
	if server == "" || port <= 0 {
		return ""
	}
	hostPort := server
	if strings.Contains(server, ":") && !strings.HasPrefix(server, "[") {
		hostPort = "[" + server + "]"
	}
	switch typ {
	case "vless":
		uid := strings.TrimSpace(stringField(proxy, "uuid"))
		if uid == "" {
			return ""
		}
		q := url.Values{}
		if netType := strings.TrimSpace(stringField(proxy, "network")); netType != "" {
			q.Set("type", netType)
		}
		if tlsBool, _ := proxy["tls"].(bool); tlsBool {
			if _, hasReality := proxy["reality-opts"]; hasReality {
				q.Set("security", "reality")
			} else {
				q.Set("security", "tls")
			}
		}
		if sni := strings.TrimSpace(stringField(proxy, "servername")); sni != "" {
			q.Set("sni", sni)
		}
		if flow := strings.TrimSpace(stringField(proxy, "flow")); flow != "" {
			q.Set("flow", flow)
		}
		if fp := strings.TrimSpace(stringField(proxy, "client-fingerprint")); fp != "" {
			q.Set("fp", fp)
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", url.PathEscape(uid), hostPort, port, q.Encode(), url.PathEscape(name))
	case "trojan":
		pass := strings.TrimSpace(stringField(proxy, "password"))
		if pass == "" {
			return ""
		}
		q := url.Values{}
		if sni := strings.TrimSpace(stringField(proxy, "sni")); sni != "" {
			q.Set("sni", sni)
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s", url.PathEscape(pass), hostPort, port, q.Encode(), url.PathEscape(name))
	case "hysteria2":
		pass := strings.TrimSpace(stringField(proxy, "password"))
		if pass == "" {
			return ""
		}
		q := url.Values{}
		if sni := strings.TrimSpace(stringField(proxy, "sni")); sni != "" {
			q.Set("sni", sni)
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d?%s#%s", url.PathEscape(pass), hostPort, port, q.Encode(), url.PathEscape(name))
	default:
		return ""
	}
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func intField(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint64:
		return int(n)
	case float64:
		return int(n)
	case string:
		parsed, _ := strconv.Atoi(strings.TrimSpace(n))
		return parsed
	default:
		return 0
	}
}

func normalizeAggregatedNodeName(flag, rawName, fallback string) string {
	trimmed := strings.TrimSpace(rawName)
	if trimmed == "" {
		trimmed = strings.TrimSpace(fallback)
	}
	if flag == "" {
		return trimmed
	}
	if startsWithFlagEmoji(trimmed) {
		return trimmed
	}
	return flag + " " + trimmed
}

func startsWithFlagEmoji(s string) bool {
	if s == "" {
		return false
	}
	r1, size1 := utf8.DecodeRuneInString(s)
	if r1 == '🌐' || r1 == '🏴' || r1 == '🏳' {
		return true
	}
	if r1 >= 0x1F1E6 && r1 <= 0x1F1FF {
		r2, _ := utf8.DecodeRuneInString(s[size1:])
		return r2 >= 0x1F1E6 && r2 <= 0x1F1FF
	}
	return false
}

func dedupAggregatedName(name string, seen map[string]int) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ""
	}
	count := seen[trimmed]
	seen[trimmed] = count + 1
	if count == 0 {
		return trimmed
	}
	return fmt.Sprintf("%s (%d)", trimmed, count+1)
}

func cloneStringAnyMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
