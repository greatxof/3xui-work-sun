package sub

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	yaml "github.com/goccy/go-yaml"
)

func buildTestTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", name, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("write tar body %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestValidateSSRFHTTPSURLBlocksUnsafeTargets(t *testing.T) {
	ctx := context.Background()
	bad := []string{
		"",
		"http://example.com/rules.json",
		"file:///etc/passwd",
		"https://127.0.0.1/rules.json",
		"https://10.0.0.1/rules.json",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::1]/rules.json",
		"https://224.0.0.1/rules.json",
		"https://192.168.1.1/rules.json",
	}
	for _, raw := range bad {
		if err := ValidateSSRFHTTPSURL(ctx, raw); err == nil {
			t.Errorf("expected SSRF validation error for %q", raw)
		}
	}
}

func TestRoscomVPNManagerSyncMirrorFallbackAndSmartOutputs(t *testing.T) {
	geoipBytes := []byte("GEOIP-TEST-DATA")
	geositeBytes := []byte("GEOSITE-TEST-DATA")

	geoipTgz := buildTestTarGz(t, map[string][]byte{
		"mihomo/private.mrs":   []byte("mrs-gi-priv"),
		"mihomo/direct.mrs":    []byte("mrs-gi-direct"),
		"mihomo/whitelist.mrs": []byte("mrs-gi-wl"),
	})
	geositeTgz := buildTestTarGz(t, map[string][]byte{
		"mihomo/private.mrs":      []byte("mrs-gs-priv"),
		"mihomo/category-ru.mrs":  []byte("mrs-gs-ru"),
		"mihomo/whitelist.mrs":    []byte("mrs-gs-wl"),
		"mihomo/category-ads.mrs": []byte("mrs-gs-ads"),
		"mihomo/win-spy.mrs":      []byte("mrs-gs-spy"),
		"mihomo/youtube.mrs":      []byte("mrs-gs-yt"),
		"mihomo/telegram.mrs":     []byte("mrs-gs-tg"),
		"mihomo/github.mrs":       []byte("mrs-gs-gh"),
		"mihomo/google-play.mrs":  []byte("mrs-gs-gp"),
		"mihomo/microsoft.mrs":    []byte("mrs-gs-ms"),
		"mihomo/apple.mrs":        []byte("mrs-gs-apple"),
	})

	happJSON := `{"Name":"RoscomVPN","GlobalProxy":"true","RouteOrder":"block-proxy-direct","DirectSites":["geosite:category-ru"],"Geoipurl":"https://upstream.invalid/geoip.dat","Geositeurl":"https://upstream.invalid/geosite.dat"}`
	incyJSON := `{"Name":"RoscomVPN","GlobalProxy":"true","RouteOrder":"block-proxy-direct","DirectSites":["geosite:category-ru"],"Geoipurl":"https://upstream.invalid/geoip.dat","Geositeurl":"https://upstream.invalid/geosite.dat"}`
	mihomoYAML := "mode: rule\nrules:\n  - MATCH,PROXY\n"

	var failAll atomic.Bool
	mux := http.NewServeMux()
	handle := func(pattern string, payload []byte) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if failAll.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(payload)
		})
	}
	handle("/happ/default.json", []byte(happJSON))
	handle("/happ/whitelist.json", []byte(happJSON))
	handle("/happ/jsonsub.json", []byte(happJSON))
	handle("/incy/default.json", []byte(incyJSON))
	handle("/incy/whitelist.json", []byte(incyJSON))
	handle("/incy/jsonsub.json", []byte(incyJSON))
	handle("/mihomo/default.yaml", []byte(mihomoYAML))
	handle("/geoip.dat", geoipBytes)
	handle("/geoip.dat.sha256", []byte(sha256Hex(geoipBytes)+"  geoip.dat\n"))
	handle("/geosite.dat", geositeBytes)
	handle("/geosite.dat.sha256", []byte(sha256Hex(geositeBytes)+"  geosite.dat\n"))
	handle("/geoip-mihomo.tar.gz", geoipTgz)
	handle("/geosite-mihomo.tar.gz", geositeTgz)

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	// Verify offline fallback before any sync.
	emptyMgr := NewRoscomVPNManager(t.TempDir(), srv.Client(), false)
	offlineHapp, cached := emptyMgr.BuildRoutingDeeplink("happ", "default", "https://sub.example.com/sub/roscomvpn/", true)
	if cached || !strings.HasPrefix(offlineHapp, "happ://routing/onadd/") {
		t.Fatalf("unexpected offline happ deeplink: cached=%v link=%q", cached, offlineHapp)
	}
	offlineOverlay := emptyMgr.BuildSmartMihomoOverlay([]string{"🇩🇪 🚀 h2Flow"}, "https://sub.example.com/sub/roscomvpn/", true)
	if _, hasProviders := offlineOverlay["rule-providers"]; hasProviders {
		t.Fatal("offline fallback must not emit rule-providers when .mrs files are not cached")
	}

	// Default manager must block loopback test server via SSRF guard.
	emptyMgr.endpoints.MihomoYAML = srv.URL + "/mihomo/default.yaml"
	if err := ValidateSSRFHTTPSURL(context.Background(), emptyMgr.endpoints.MihomoYAML); err == nil {
		t.Fatal("expected loopback httptest URL to be rejected by ValidateSSRFHTTPSURL")
	}

	// Test full sync with mocked TLS endpoints.
	cacheDir := t.TempDir()
	mgr := NewRoscomVPNManager(cacheDir, srv.Client(), false)
	mgr.urlValidator = func(context.Context, string) error { return nil }
	mgr.endpoints = RoscomVPNEndpoints{
		HappJSON: map[string]string{
			"default":   srv.URL + "/happ/default.json",
			"whitelist": srv.URL + "/happ/whitelist.json",
			"jsonsub":   srv.URL + "/happ/jsonsub.json",
		},
		IncyJSON: map[string]string{
			"default":   srv.URL + "/incy/default.json",
			"whitelist": srv.URL + "/incy/whitelist.json",
			"jsonsub":   srv.URL + "/incy/jsonsub.json",
		},
		MihomoYAML:    srv.URL + "/mihomo/default.yaml",
		GeoIPDat:      srv.URL + "/geoip.dat",
		GeoIPSHA256:   srv.URL + "/geoip.dat.sha256",
		GeoIPMihomo:   srv.URL + "/geoip-mihomo.tar.gz",
		GeositeDat:    srv.URL + "/geosite.dat",
		GeositeSHA256: srv.URL + "/geosite.dat.sha256",
		GeositeMihomo: srv.URL + "/geosite-mihomo.tar.gz",
	}

	meta, err := mgr.SyncNow(context.Background())
	if err != nil {
		t.Fatalf("SyncNow failed: %v", err)
	}
	if meta.Status != "ok" || len(meta.Files) < 15 {
		t.Fatalf("unexpected sync meta: status=%s files=%d", meta.Status, len(meta.Files))
	}
	if meta.SyncIntervalHours != 6 {
		t.Fatalf("SyncIntervalHours = %d, want 6", meta.SyncIntervalHours)
	}
	if _, err := time.Parse(time.RFC3339, meta.LastSyncedAt); err != nil {
		t.Fatalf("invalid LastSyncedAt %q: %v", meta.LastSyncedAt, err)
	}
	if _, err := time.Parse(time.RFC3339, meta.NextSyncAt); err != nil {
		t.Fatalf("invalid NextSyncAt %q: %v", meta.NextSyncAt, err)
	}

	// Verify ServeMirrorFile blocks path traversal and serves valid .mrs/.dat files.
	if _, _, _, ok := mgr.ServeMirrorFile("../etc/passwd"); ok {
		t.Fatal("ServeMirrorFile must reject path traversal")
	}
	if _, _, _, ok := mgr.ServeMirrorFile("bad.exe"); ok {
		t.Fatal("ServeMirrorFile must reject disallowed extension")
	}
	data, ctype, etag, ok := mgr.ServeMirrorFile("geosite-category-ru.mrs")
	if !ok || string(data) != "mrs-gs-ru" || ctype != "application/octet-stream" || etag == "" {
		t.Fatalf("ServeMirrorFile failed: ok=%v len=%d ctype=%q etag=%q", ok, len(data), ctype, etag)
	}

	// Verify Happ and Incy deeplinks rewrite Geoipurl/Geositeurl to local mirror.
	mirrorURL := "https://sub.example.com/sub/roscomvpn/"
	happLink, isCached := mgr.BuildRoutingDeeplink("happ", "default", mirrorURL, true)
	if !isCached || !strings.HasPrefix(happLink, "happ://routing/onadd/") {
		t.Fatalf("unexpected cached happ link: %v %q", isCached, happLink)
	}
	decodedHapp, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(happLink, "happ://routing/onadd/"))
	if err != nil {
		t.Fatalf("decode happ base64: %v", err)
	}
	var happObj map[string]any
	if err := json.Unmarshal(decodedHapp, &happObj); err != nil {
		t.Fatalf("unmarshal happ json: %v", err)
	}
	if happObj["Geoipurl"] != mirrorURL+"geoip.dat" || happObj["Geositeurl"] != mirrorURL+"geosite.dat" {
		t.Fatalf("local mirror URLs not rewritten in Happ profile: %v / %v", happObj["Geoipurl"], happObj["Geositeurl"])
	}

	incyLink, isCached := mgr.BuildRoutingDeeplink("incy", "default", mirrorURL, true)
	if !isCached || !strings.HasPrefix(incyLink, "incy://routing/onadd/") {
		t.Fatalf("unexpected cached incy link: %v %q", isCached, incyLink)
	}

	// Verify Smart Mihomo config + validateClashRouteGraph + YAML roundtrip.
	proxies := []map[string]any{
		{"name": "🇩🇪 🔐 WireGuard", "type": "wireguard", "server": "198.51.100.1", "port": 51820},
		{"name": "🇩🇪 🌀 Hysteria2", "type": "hysteria2", "server": "198.51.100.1", "port": 24443},
		{"name": "🇩🇪 ⚡ VLESS REALITY", "type": "vless", "server": "198.51.100.1", "port": 9443, "flow": "xtls-rprx-vision"},
		{"name": "🇩🇪 🚀 VLESS XHTTP h2Flow", "type": "vless", "server": "198.51.100.1", "port": 10443},
	}
	sorted := sortClashProxiesByPriority(proxies)
	if sorted[0]["name"] != "🇩🇪 🚀 VLESS XHTTP h2Flow" ||
		sorted[1]["name"] != "🇩🇪 ⚡ VLESS REALITY" ||
		sorted[2]["name"] != "🇩🇪 🌀 Hysteria2" ||
		sorted[3]["name"] != "🇩🇪 🔐 WireGuard" {
		t.Fatalf("unexpected proxy priority order: %v", sorted)
	}
	names := make([]string, len(sorted))
	for i, p := range sorted {
		names[i] = p["name"].(string)
	}
	overlay := mgr.BuildSmartMihomoOverlay(names, mirrorURL, true)
	fullCfg := map[string]any{
		"proxies":        sorted,
		"proxy-groups":   overlay["proxy-groups"],
		"dns":            overlay["dns"],
		"rule-providers": overlay["rule-providers"],
		"rules":          overlay["rules"],
	}
	if err := validateClashRouteGraph(fullCfg); err != nil {
		t.Fatalf("validateClashRouteGraph failed on smart Mihomo config: %v", err)
	}
	providers := fullCfg["rule-providers"].(map[string]any)
	for provName, rawProv := range providers {
		provMap := rawProv.(map[string]any)
		if provMap["interval"] != 43200 {
			t.Fatalf("rule-provider %s interval = %v, want 43200", provName, provMap["interval"])
		}
	}
	ruProv := providers["category-ru"].(map[string]any)
	if ruProv["url"] != mirrorURL+"geosite-category-ru.mrs" {
		t.Fatalf("rule-provider URL = %v, want local mirror URL", ruProv["url"])
	}
	yamlBytes, err := marshalClashYAML(fullCfg)
	if err != nil {
		t.Fatalf("marshalClashYAML failed: %v", err)
	}
	var roundTrip map[string]any
	if err := yaml.Unmarshal(yamlBytes, &roundTrip); err != nil {
		t.Fatalf("generated Mihomo YAML did not parse: %v", err)
	}

	// Verify graceful fallback preserves existing cache and ok status when upstream returns 500.
	failAll.Store(true)
	errMeta, err := mgr.SyncNow(context.Background())
	if err == nil {
		t.Fatal("expected error when upstream returns 500")
	}
	if errMeta.Status != "ok" || errMeta.LastError == "" {
		t.Fatalf("expected working cache status to stay ok with LastError recorded, got status=%q err=%q", errMeta.Status, errMeta.LastError)
	}
	if !mgr.HasCachedGeoFiles() || !mgr.HasCachedMihomoRuleSets() {
		t.Fatal("existing cache must be preserved when sync fails")
	}
	dataAfterFail, _, _, ok := mgr.ServeMirrorFile("geosite-category-ru.mrs")
	if !ok || string(dataAfterFail) != "mrs-gs-ru" {
		t.Fatalf("cached file mutated after failed sync: ok=%v data=%q", ok, string(dataAfterFail))
	}
}

func TestRoscomVPNAutoSyncSchedulerAndConcurrency(t *testing.T) {
	if def := DefaultRoscomVPNConfig(); def.SyncIntervalHours != 6 {
		t.Fatalf("DefaultRoscomVPNConfig().SyncIntervalHours = %d, want 6", def.SyncIntervalHours)
	}

	geoipBytes := []byte("GEOIP-SCHED")
	geositeBytes := []byte("GEOSITE-SCHED")
	geoipTgz := buildTestTarGz(t, map[string][]byte{
		"mihomo/private.mrs": []byte("mrs-gi-priv"),
		"mihomo/direct.mrs":  []byte("mrs-gi-direct"),
	})
	geositeTgz := buildTestTarGz(t, map[string][]byte{
		"mihomo/private.mrs":     []byte("mrs-gs-priv"),
		"mihomo/category-ru.mrs": []byte("mrs-gs-ru"),
		"mihomo/whitelist.mrs":   []byte("mrs-gs-wl"),
		"mihomo/category-ads.mrs": []byte("mrs-gs-ads"),
		"mihomo/win-spy.mrs":     []byte("mrs-gs-spy"),
		"mihomo/youtube.mrs":     []byte("mrs-gs-yt"),
		"mihomo/telegram.mrs":    []byte("mrs-gs-tg"),
		"mihomo/github.mrs":      []byte("mrs-gs-gh"),
		"mihomo/google-play.mrs": []byte("mrs-gs-gp"),
		"mihomo/microsoft.mrs":   []byte("mrs-gs-ms"),
		"mihomo/apple.mrs":       []byte("mrs-gs-apple"),
	})
	happJSON := `{"Name":"RoscomVPN","GlobalProxy":"true","Geoipurl":"https://upstream.invalid/geoip.dat","Geositeurl":"https://upstream.invalid/geosite.dat"}`

	var hitCount atomic.Int32
	mux := http.NewServeMux()
	handle := func(pattern string, payload []byte) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if pattern == "/mihomo/default.yaml" {
				hitCount.Add(1)
			}
			_, _ = w.Write(payload)
		})
	}
	handle("/happ/default.json", []byte(happJSON))
	handle("/happ/whitelist.json", []byte(happJSON))
	handle("/happ/jsonsub.json", []byte(happJSON))
	handle("/incy/default.json", []byte(happJSON))
	handle("/incy/whitelist.json", []byte(happJSON))
	handle("/incy/jsonsub.json", []byte(happJSON))
	handle("/mihomo/default.yaml", []byte("mode: rule\nrules:\n  - MATCH,PROXY\n"))
	handle("/geoip.dat", geoipBytes)
	handle("/geoip.dat.sha256", []byte(sha256Hex(geoipBytes)+"  geoip.dat\n"))
	handle("/geosite.dat", geositeBytes)
	handle("/geosite.dat.sha256", []byte(sha256Hex(geositeBytes)+"  geosite.dat\n"))
	handle("/geoip-mihomo.tar.gz", geoipTgz)
	handle("/geosite-mihomo.tar.gz", geositeTgz)

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	mgr := NewRoscomVPNManager(t.TempDir(), srv.Client(), false)
	mgr.urlValidator = func(context.Context, string) error { return nil }
	mgr.startupDelayOverride = -1
	mgr.schedIntervalOverride = 30 * time.Millisecond
	mgr.endpoints = RoscomVPNEndpoints{
		HappJSON: map[string]string{
			"default":   srv.URL + "/happ/default.json",
			"whitelist": srv.URL + "/happ/whitelist.json",
			"jsonsub":   srv.URL + "/happ/jsonsub.json",
		},
		IncyJSON: map[string]string{
			"default":   srv.URL + "/incy/default.json",
			"whitelist": srv.URL + "/incy/whitelist.json",
			"jsonsub":   srv.URL + "/incy/jsonsub.json",
		},
		MihomoYAML:    srv.URL + "/mihomo/default.yaml",
		GeoIPDat:      srv.URL + "/geoip.dat",
		GeoIPSHA256:   srv.URL + "/geoip.dat.sha256",
		GeoIPMihomo:   srv.URL + "/geoip-mihomo.tar.gz",
		GeositeDat:    srv.URL + "/geosite.dat",
		GeositeSHA256: srv.URL + "/geosite.dat.sha256",
		GeositeMihomo: srv.URL + "/geosite-mihomo.tar.gz",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr.StartAutoSync(ctx)
	mgr.StartAutoSync(ctx) // idempotent second start

	deadline := time.Now().Add(3 * time.Second)
	for hitCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if hitCount.Load() < 2 {
		t.Fatalf("expected startup + scheduled sync ticks (>=2), got %d", hitCount.Load())
	}

	// Concurrent manual and scheduled sync calls must serialize cleanly without race/error.
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			trig := "manual"
			if idx%2 == 0 {
				trig = "scheduled"
			}
			if _, err := mgr.SyncWithTrigger(ctx, trig); err != nil {
				t.Errorf("concurrent SyncWithTrigger(%s) failed: %v", trig, err)
			}
		}(i)
	}
	wg.Wait()

	mgr.StopAutoSync()
	hitsAfterStop := hitCount.Load()
	time.Sleep(80 * time.Millisecond)
	if hitCount.Load() != hitsAfterStop {
		t.Fatalf("scheduler continued ticking after StopAutoSync: before=%d after=%d", hitsAfterStop, hitCount.Load())
	}
}
