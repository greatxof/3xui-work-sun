package sub

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubAggregatorSSRFValidation(t *testing.T) {
	agg := NewSubAggregator(false)
	ctx := context.Background()

	badURLs := []string{
		"http://example.com/sub.txt",
		"https://127.0.0.1/sub",
		"https://[::1]/sub",
		"https://10.0.0.1/sub",
		"https://169.254.169.254/latest/meta-data",
		"https://192.168.1.10/sub",
		"https://localhost/sub",
	}
	for _, u := range badURLs {
		_, err := agg.AddSource(ctx, SubscriptionSource{
			Name:    "BadSource",
			URL:     u,
			Enabled: true,
		})
		if err == nil {
			t.Fatalf("expected SSRF validation error for %s, got nil", u)
		}
	}
}

func TestSubAggregatorFetchCacheFallbackAndFormats(t *testing.T) {
	var mode atomic.Int32 // 0 = base64 URIs, 1 = clash YAML, 2 = 500 error
	var hits atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch mode.Load() {
		case 0:
			raw := "vless://11111111-1111-1111-1111-111111111111@v1.example.net:443?security=tls#NL-Edge\n" +
				"vless://22222222-2222-2222-2222-222222222222@v2.example.net:443?security=tls#\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1%20AlreadyFlagged\n"
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(raw))))
		case 1:
			yamlBody := `proxies:
  - name: FI-Node
    type: vless
    server: fi.example.net
    port: 443
    uuid: 33333333-3333-3333-3333-333333333333
    tls: true
    network: tcp
`
			_, _ = w.Write([]byte(yamlBody))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	nowVal := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	agg := NewSubAggregator(false)
	agg.now = func() time.Time { return nowVal }
	agg.urlValidator = func(context.Context, string) error { return nil }
	agg.clientFactory = func(timeout time.Duration) *http.Client {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		return &http.Client{Timeout: timeout, Transport: tr}
	}

	src1, err := agg.AddSource(context.Background(), SubscriptionSource{
		Name:        "Netherlands Backup",
		URL:         srv.URL + "/sub1",
		CountryCode: "NL",
		Enabled:     true,
		TimeoutSec:  3,
		CacheTTLSec: 60,
	})
	if err != nil {
		t.Fatalf("AddSource failed: %v", err)
	}

	uris := agg.CollectActiveURIs(context.Background())
	if len(uris) != 2 {
		t.Fatalf("expected 2 aggregated URIs, got %d: %v", len(uris), uris)
	}
	if !strings.Contains(uris[0], "NL-Edge") || !strings.Contains(linkDisplayName(uris[0]), "\U0001F1F3\U0001F1F1") {
		t.Fatalf("expected NL flag prefix on first URI remark, got %q", linkDisplayName(uris[0]))
	}
	secondName := linkDisplayName(uris[1])
	if strings.Count(secondName, "\U0001F1F3\U0001F1F1") != 1 {
		t.Fatalf("expected no double-flagging, got %q", secondName)
	}

	// Second call within TTL must hit cache without hitting HTTP server.
	prevHits := hits.Load()
	_ = agg.CollectActiveURIs(context.Background())
	if hits.Load() != prevHits {
		t.Fatalf("expected TTL cache hit, got %d -> %d HTTP calls", prevHits, hits.Load())
	}

	// Advance past TTL and break upstream with 500 -> graceful stale cache fallback.
	nowVal = nowVal.Add(2 * time.Minute)
	mode.Store(2)
	uris = agg.CollectActiveURIs(context.Background())
	if len(uris) != 2 {
		t.Fatalf("expected stale cache fallback on HTTP 500, got %d", len(uris))
	}
	listed := agg.ListSources()
	if len(listed) != 1 || listed[0].LastError == "" {
		t.Fatalf("expected LastError recorded on fallback, got %+v", listed)
	}

	// Switch to Clash YAML on source 2 and verify YAML parsing + Clash proxy output.
	mode.Store(1)
	_, err = agg.AddSource(context.Background(), SubscriptionSource{
		Name:        "Finland Clash",
		URL:         srv.URL + "/clash",
		CountryCode: "FI",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("AddSource yaml failed: %v", err)
	}
	nowVal = nowVal.Add(2 * time.Minute)
	mode.Store(1)
	clashProxies := agg.CollectActiveClashProxies(context.Background(), &SubClashService{})
	if len(clashProxies) < 1 {
		t.Fatalf("expected parsed Clash YAML proxy, got %v", clashProxies)
	}
	foundFI := false
	for _, p := range clashProxies {
		name, _ := p["name"].(string)
		if strings.Contains(name, "FI-Node") && strings.Contains(name, "\U0001F1EB\U0001F1EE") {
			foundFI = true
		}
	}
	if !foundFI {
		t.Fatalf("expected FI-flagged Clash proxy in %v", clashProxies)
	}

	// Delete source 1 and verify list shrinks.
	if err := agg.DeleteSource(src1.ID); err != nil {
		t.Fatalf("DeleteSource failed: %v", err)
	}
	if len(agg.ListSources()) != 1 {
		t.Fatalf("expected 1 remaining source")
	}
}

func TestSubAggregatorDeduplicationAndSizeCap(t *testing.T) {
	seen := map[string]int{}
	if got := dedupAggregatedName("NL Node", seen); got != "NL Node" {
		t.Fatalf("first dedup got %q", got)
	}
	if got := dedupAggregatedName("NL Node", seen); got != "NL Node (2)" {
		t.Fatalf("second dedup got %q", got)
	}
	if got := dedupAggregatedName("NL Node", seen); got != "NL Node (3)" {
		t.Fatalf("third dedup got %q", got)
	}

	bigSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := strings.Repeat("a", 4096)
		for i := 0; i < (subAggregatorMaxBytes/4096)+10; i++ {
			_, _ = fmt.Fprint(w, chunk)
		}
	}))
	defer bigSrv.Close()

	agg := NewSubAggregator(false)
	agg.urlValidator = func(context.Context, string) error { return nil }
	agg.clientFactory = func(timeout time.Duration) *http.Client {
		tr := bigSrv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		return &http.Client{Timeout: timeout, Transport: tr}
	}
	src, err := agg.AddSource(context.Background(), SubscriptionSource{
		Name:    "Oversized",
		URL:     bigSrv.URL,
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("AddSource error: %v", err)
	}
	res := agg.TestSource(context.Background(), src.ID)
	if res.OK || !strings.Contains(res.Error, "limit") {
		t.Fatalf("expected size limit error, got %+v", res)
	}
}
