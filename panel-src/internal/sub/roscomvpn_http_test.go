package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func seedSmartSubMultiProtocolDB(t *testing.T, subId string) {
	t.Helper()
	seedSubDB(t)
	db := database.GetDB()

	// Seed 3 inbounds in reverse order of priority with equal SubSortIndex to verify tie-breaking priority sorting.
	inbounds := []struct {
		id     int
		tag    string
		remark string
		port   int
		proto  model.Protocol
		stream string
		client model.Client
	}{
		{
			id:     10,
			tag:    "HY2",
			remark: "🇩🇪 🌀 Hysteria2",
			port:   24443,
			proto:  model.Hysteria,
			stream: `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"sub.example.com","alpn":["h3"]}}`,
			client: model.Client{Email: "u-hy2@test", SubID: subId, Auth: "hy2-auth", Enable: true},
		},
		{
			id:     11,
			tag:    "VISION",
			remark: "🇩🇪 ⚡ VLESS REALITY Vision",
			port:   9443,
			proto:  model.VLESS,
			stream: `{"network":"tcp","security":"reality","realitySettings":{"serverNames":["example.com"],"publicKey":"pubk","shortIds":["aa"]}}`,
			client: model.Client{Email: "u-vis@test", SubID: subId, ID: "11111111-1111-1111-1111-111111111111", Flow: "xtls-rprx-vision", Enable: true},
		},
		{
			id:     12,
			tag:    "H2FLOW",
			remark: "🇩🇪 🚀 VLESS XHTTP h2Flow",
			port:   10443,
			proto:  model.VLESS,
			stream: `{"network":"xhttp","security":"reality","xhttpSettings":{"path":"/xh","mode":"auto","h2Flow":true},"realitySettings":{"serverNames":["example.com"],"publicKey":"pubk","shortIds":["bb"]}}`,
			client: model.Client{Email: "u-h2@test", SubID: subId, ID: "22222222-2222-2222-2222-222222222222", Enable: true},
		},
	}

	for _, item := range inbounds {
		cBytes, _ := json.Marshal([]model.Client{item.client})
		settings := `{"clients":` + string(cBytes) + `}`
		if item.proto == model.Hysteria {
			settings = `{"version":2,"clients":` + string(cBytes) + `}`
		}
		ib := &model.Inbound{
			Id:             item.id,
			UserId:         1,
			Tag:            item.tag,
			Remark:         item.remark,
			Enable:         true,
			Port:           item.port,
			Protocol:       item.proto,
			Settings:       settings,
			StreamSettings: item.stream,
			SubSortIndex:   1,
		}
		if err := db.Create(ib).Error; err != nil {
			t.Fatalf("create inbound %s: %v", item.tag, err)
		}
		rec := &model.ClientRecord{
			Id:     item.id,
			Email:  item.client.Email,
			SubID:  subId,
			UUID:   item.client.ID,
			Auth:   item.client.Auth,
			Flow:   item.client.Flow,
			Enable: true,
		}
		if err := db.Create(rec).Error; err != nil {
			t.Fatalf("create client %s: %v", item.client.Email, err)
		}
		if err := db.Create(&model.ClientInbound{InboundId: ib.Id, ClientId: rec.Id}).Error; err != nil {
			t.Fatalf("link client %s: %v", item.client.Email, err)
		}
		if err := db.Create(&xray.ClientTraffic{InboundId: ib.Id, Email: item.client.Email, Enable: true}).Error; err != nil {
			t.Fatalf("traffic %s: %v", item.client.Email, err)
		}
	}
}

func seedFakeRoscomvpnCache(t *testing.T) {
	t.Helper()
	cacheDir := t.TempDir()
	prev := DefaultRoscomVPNManager
	mgr := NewRoscomVPNManager(cacheDir, nil, true)
	t.Cleanup(func() { DefaultRoscomVPNManager = prev })
	DefaultRoscomVPNManager = mgr

	for _, name := range requiredMihomoMRSFiles {
		if err := atomicWriteFile(filepath.Join(cacheDir, name), []byte("mrs-"+name)); err != nil {
			t.Fatalf("write fake %s: %v", name, err)
		}
	}
	for _, f := range []string{"geoip.dat", "geosite.dat"} {
		if err := atomicWriteFile(filepath.Join(cacheDir, f), []byte("dat-"+f)); err != nil {
			t.Fatalf("write fake %s: %v", f, err)
		}
	}
	happJSON := `{"Name":"RoscomVPN","GlobalProxy":"true","RouteOrder":"block-proxy-direct","Geoipurl":"https://upstream/geoip.dat","Geositeurl":"https://upstream/geosite.dat"}`
	incyJSON := `{"Name":"RoscomVPN","GlobalProxy":"true","RouteOrder":"block-proxy-direct","Geoipurl":"https://upstream/geoip.dat","Geositeurl":"https://upstream/geosite.dat"}`
	if err := atomicWriteFile(filepath.Join(cacheDir, "happ-default.json"), []byte(happJSON)); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(filepath.Join(cacheDir, "incy-default.json"), []byte(incyJSON)); err != nil {
		t.Fatal(err)
	}
}

func TestSmartMihomoHappIncyAndMirrorEndpoints(t *testing.T) {
	const subId = "s-smart-v14"
	seedSmartSubMultiProtocolDB(t, subId)
	seedFakeRoscomvpnCache(t)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	NewSUBController(router.Group("/"),
		WithSUBEncryption(false),
		WithSUBClashEnabled(true),
		WithSUBTitle("WorkSun VIP"),
		WithSUBUpdateInterval("12"),
		WithSUBSupportURL("https://support.example.com"),
	)

	// 1. Local mirror endpoint serves cached .mrs and rejects unknown paths.
	wMirror := httptest.NewRecorder()
	router.ServeHTTP(wMirror, httptest.NewRequest(http.MethodGet, "https://sub.example.com/sub/roscomvpn/geosite-category-ru.mrs", nil))
	if wMirror.Code != http.StatusOK || wMirror.Body.String() != "mrs-geosite-category-ru.mrs" {
		t.Fatalf("mirror GET failed: code=%d body=%q", wMirror.Code, wMirror.Body.String())
	}
	wBad := httptest.NewRecorder()
	router.ServeHTTP(wBad, httptest.NewRequest(http.MethodGet, "https://sub.example.com/sub/roscomvpn/not-allowed.txt", nil))
	if wBad.Code != http.StatusNotFound {
		t.Fatalf("mirror disallowed file status = %d, want 404", wBad.Code)
	}

	// 2. Smart Clash / Mihomo YAML endpoint.
	wClash := httptest.NewRecorder()
	router.ServeHTTP(wClash, httptest.NewRequest(http.MethodGet, "https://sub.example.com/clash/"+subId, nil))
	if wClash.Code != http.StatusOK {
		t.Fatalf("clash GET status = %d", wClash.Code)
	}
	var clashDoc map[string]any
	if err := yaml.Unmarshal(wClash.Body.Bytes(), &clashDoc); err != nil {
		t.Fatalf("clash YAML parse error: %v\n%s", err, wClash.Body.String())
	}
	if err := validateClashRouteGraph(clashDoc); err != nil {
		t.Fatalf("clash route graph invalid: %v", err)
	}
	yamlText := wClash.Body.String()
	for _, want := range []string{"🚀 Proxy", "⚡ Auto", "🛡️ Fallback", "🤖 AI", "https://sub.example.com/sub/roscomvpn/geosite-category-ru.mrs"} {
		if !strings.Contains(yamlText, want) {
			t.Fatalf("smart Mihomo YAML missing %q:\n%s", want, yamlText)
		}
	}

	// 3. Smart Happ subscription.
	wHapp := httptest.NewRecorder()
	reqHapp := httptest.NewRequest(http.MethodGet, "https://sub.example.com/sub/"+subId, nil)
	reqHapp.Header.Set("User-Agent", "Happ/2.1.0")
	router.ServeHTTP(wHapp, reqHapp)
	if wHapp.Code != http.StatusOK {
		t.Fatalf("happ GET status = %d", wHapp.Code)
	}
	routingHdr := wHapp.Header().Get("Routing")
	if !strings.HasPrefix(routingHdr, "happ://routing/onadd/") || wHapp.Header().Get("Routing-Enable") != "true" {
		t.Fatalf("unexpected Happ headers: Routing=%q Routing-Enable=%q", routingHdr, wHapp.Header().Get("Routing-Enable"))
	}
	decodedHapp, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(routingHdr, "happ://routing/onadd/"))
	if err != nil || !strings.Contains(string(decodedHapp), "https://sub.example.com/sub/roscomvpn/geoip.dat") {
		t.Fatalf("Happ profile did not use local mirror geoip.dat: err=%v json=%s", err, string(decodedHapp))
	}
	happLines := strings.Split(strings.TrimSpace(wHapp.Body.String()), "\n")
	if len(happLines) != 3 || !strings.Contains(happLines[0], "h2Flow") || !strings.Contains(happLines[1], "Vision") || !strings.Contains(happLines[2], "Hysteria2") {
		t.Fatalf("Happ nodes not sorted by equal-SubSortIndex priority tie-breaker: %v", happLines)
	}
	clashProxies, _ := clashDoc["proxies"].([]any)
	if len(clashProxies) != 3 {
		t.Fatalf("Clash proxies len = %d, want 3", len(clashProxies))
	}
	p0Name, _ := clashProxies[0].(map[string]any)["name"].(string)
	p1Name, _ := clashProxies[1].(map[string]any)["name"].(string)
	p2Name, _ := clashProxies[2].(map[string]any)["name"].(string)
	if !strings.Contains(p0Name, "h2Flow") || !strings.Contains(p1Name, "Vision") || !strings.Contains(p2Name, "Hysteria2") {
		t.Fatalf("Clash nodes not sorted by equal-SubSortIndex priority tie-breaker: [%q, %q, %q]", p0Name, p1Name, p2Name)
	}

	// 4. Smart Incy subscription.
	wIncy := httptest.NewRecorder()
	reqIncy := httptest.NewRequest(http.MethodGet, "https://sub.example.com/sub/"+subId, nil)
	reqIncy.Header.Set("User-Agent", "INCY/1.0/ios")
	router.ServeHTTP(wIncy, reqIncy)
	if wIncy.Code != http.StatusOK {
		t.Fatalf("incy GET status = %d", wIncy.Code)
	}
	if wIncy.Header().Get("Routing") != "" {
		t.Fatalf("Incy response must not carry Routing header, got %q", wIncy.Header().Get("Routing"))
	}
	if !strings.Contains(wIncy.Body.String(), "incy://routing/onadd/") {
		t.Fatalf("Incy body missing incy://routing/onadd/ line:\n%s", wIncy.Body.String())
	}
}

func TestDynamicRandomizedSubPathAndUpdateInterval(t *testing.T) {
	const subId = "s-rand-v143"
	const randSubPath = "/sub-a1b2c3d4e5f6/"
	seedSmartSubMultiProtocolDB(t, subId)
	seedFakeRoscomvpnCache(t)

	staleHapp := "happ://routing/onadd/" + base64.StdEncoding.EncodeToString([]byte(
		`{"Name":"RoscomVPN","Geoipurl":"https://sub.example.com/sub/roscomvpn/geoip.dat","Geositeurl":"https://sub.example.com/sub/roscomvpn/geosite.dat"}`,
	))

	gin.SetMode(gin.TestMode)
	router := gin.New()
	NewSUBController(router.Group("/"),
		WithSUBPath(randSubPath),
		WithSUBEncryption(false),
		WithSUBClashEnabled(true),
		WithSUBClashEnableRouting(true),
		WithSUBClashRules("https://github.com/hydraponique/roscomvpn-routing/blob/main/MIHOMO/default.yaml"),
		WithSUBEnableRouting(true),
		WithSUBRoutingRules(staleHapp),
		WithSUBUpdateInterval("24"),
	)

	// 1. Mihomo uses randomized subPath and interval: 43200 even when subClashRules points to upstream RoscomVPN URL.
	wClash := httptest.NewRecorder()
	router.ServeHTTP(wClash, httptest.NewRequest(http.MethodGet, "https://sub.example.com/clash/"+subId, nil))
	if wClash.Code != http.StatusOK {
		t.Fatalf("clash GET status = %d", wClash.Code)
	}
	if got := wClash.Header().Get("Profile-Update-Interval"); got != "12" {
		t.Fatalf("clash Profile-Update-Interval = %q, want 12", got)
	}
	yamlText := wClash.Body.String()
	if strings.Contains(yamlText, "/sub/roscomvpn/") {
		t.Fatalf("Mihomo YAML leaked legacy /sub/roscomvpn/ path:\n%s", yamlText)
	}
	if !strings.Contains(yamlText, "https://sub.example.com"+randSubPath+"roscomvpn/geosite-category-ru.mrs") {
		t.Fatalf("Mihomo YAML missing randomized subPath mirror URL:\n%s", yamlText)
	}
	if !strings.Contains(yamlText, "interval: 43200") {
		t.Fatalf("Mihomo YAML missing interval: 43200:\n%s", yamlText)
	}

	// 2. Happ overrides stale RoscomVPN happ://routing/onadd/... with fresh randomized subPath and sets Profile-Update-Interval: 12.
	wHapp := httptest.NewRecorder()
	reqHapp := httptest.NewRequest(http.MethodGet, "https://sub.example.com"+randSubPath+subId, nil)
	reqHapp.Header.Set("User-Agent", "Happ/2.2.0")
	router.ServeHTTP(wHapp, reqHapp)
	if wHapp.Code != http.StatusOK {
		t.Fatalf("happ GET status = %d", wHapp.Code)
	}
	if got := wHapp.Header().Get("Profile-Update-Interval"); got != "12" {
		t.Fatalf("happ Profile-Update-Interval = %q, want 12", got)
	}
	routingHdr := wHapp.Header().Get("Routing")
	if !strings.HasPrefix(routingHdr, "happ://routing/onadd/") {
		t.Fatalf("expected happ://routing/onadd/ header, got %q", routingHdr)
	}
	decodedHapp, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(routingHdr, "happ://routing/onadd/"))
	if err != nil {
		t.Fatalf("decode happ base64: %v", err)
	}
	decodedHappStr := string(decodedHapp)
	if strings.Contains(decodedHappStr, "/sub/roscomvpn/") {
		t.Fatalf("Happ Routing leaked legacy /sub/roscomvpn/ path: %s", decodedHappStr)
	}
	if !strings.Contains(decodedHappStr, "https://sub.example.com"+randSubPath+"roscomvpn/geoip.dat") {
		t.Fatalf("Happ Routing missing randomized subPath mirror URL: %s", decodedHappStr)
	}

	// 3. Incy also receives randomized subPath and Profile-Update-Interval: 12.
	wIncy := httptest.NewRecorder()
	reqIncy := httptest.NewRequest(http.MethodGet, "https://sub.example.com"+randSubPath+subId, nil)
	reqIncy.Header.Set("User-Agent", "INCY/1.0/ios")
	router.ServeHTTP(wIncy, reqIncy)
	if wIncy.Code != http.StatusOK {
		t.Fatalf("incy GET status = %d", wIncy.Code)
	}
	if got := wIncy.Header().Get("Profile-Update-Interval"); got != "12" {
		t.Fatalf("incy Profile-Update-Interval = %q, want 12", got)
	}
	var incyLine string
	for line := range strings.SplitSeq(wIncy.Body.String(), "\n") {
		if strings.HasPrefix(line, "incy://routing/onadd/") {
			incyLine = line
			break
		}
	}
	if incyLine == "" {
		t.Fatalf("Incy body missing incy://routing/onadd/ line:\n%s", wIncy.Body.String())
	}
	decodedIncy, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(incyLine, "incy://routing/onadd/"))
	if err != nil {
		t.Fatalf("decode incy base64: %v", err)
	}
	if !strings.Contains(string(decodedIncy), "https://sub.example.com"+randSubPath+"roscomvpn/geoip.dat") {
		t.Fatalf("Incy Routing missing randomized subPath mirror URL: %s", string(decodedIncy))
	}

	// 4. Custom non-RoscomVPN rules and smaller admin interval (<12) remain preserved.
	customHapp := "happ://routing/onadd/" + base64.StdEncoding.EncodeToString([]byte(`{"Name":"CustomCorp","DirectSites":["domain:corp.example"]}`))
	customRouter := gin.New()
	NewSUBController(customRouter.Group("/"),
		WithSUBPath(randSubPath),
		WithSUBEncryption(false),
		WithSUBEnableRouting(true),
		WithSUBRoutingRules(customHapp),
		WithSUBUpdateInterval("6"),
	)
	wCustom := httptest.NewRecorder()
	reqCustom := httptest.NewRequest(http.MethodGet, "https://sub.example.com"+randSubPath+subId, nil)
	reqCustom.Header.Set("User-Agent", "Happ/2.2.0")
	customRouter.ServeHTTP(wCustom, reqCustom)
	if got := wCustom.Header().Get("Profile-Update-Interval"); got != "6" {
		t.Fatalf("custom smaller interval = %q, want 6", got)
	}
	if got := wCustom.Header().Get("Routing"); got != customHapp {
		t.Fatalf("custom non-RoscomVPN Routing was overwritten: got %q want %q", got, customHapp)
	}
}
