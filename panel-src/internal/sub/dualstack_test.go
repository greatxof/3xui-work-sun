package sub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v3/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func writeTempDualStackState(t *testing.T, payload string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dualstack-state.json")
	if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
		t.Fatalf("write dualstack state: %v", err)
	}
	return path
}

func TestDualStackStateLoaderValidationAndFallbacks(t *testing.T) {
	// Under go test, empty env + empty field override must skip /var/lib/3xui-work-sun/dualstack-state.json.
	t.Setenv(DualStackStateEnvVar, "")
	if got := (&SubService{}).activeDualStackIPv6(); got != "" {
		t.Fatalf("expected empty IPv6 without explicit state file under go test, got %q", got)
	}

	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{
			name:    "valid canonical",
			payload: `{"ipv6_enabled":true,"public_ipv6":"2001:db8::2","requested_mode":"auto","reason":"dual-stack active","updated_at":"2026-12-03T00:00:00Z"}`,
			want:    "2001:db8::2",
		},
		{
			name:    "valid bracketed and non-canonical",
			payload: `{"ipv6_enabled":true,"public_ipv6":" [2001:0db8:0000:0000::2] "}`,
			want:    "2001:db8::2",
		},
		{
			name:    "disabled",
			payload: `{"ipv6_enabled":false,"public_ipv6":"2001:db8::2"}`,
			want:    "",
		},
		{
			name:    "malformed json",
			payload: `{not-json`,
			want:    "",
		},
		{
			name:    "ipv4 rejected",
			payload: `{"ipv6_enabled":true,"public_ipv6":"203.0.113.10"}`,
			want:    "",
		},
		{
			name:    "loopback rejected",
			payload: `{"ipv6_enabled":true,"public_ipv6":"::1"}`,
			want:    "",
		},
		{
			name:    "unspecified rejected",
			payload: `{"ipv6_enabled":true,"public_ipv6":"::"}`,
			want:    "",
		},
		{
			name:    "link-local unicast rejected",
			payload: `{"ipv6_enabled":true,"public_ipv6":"fe80::1"}`,
			want:    "",
		},
		{
			name:    "multicast rejected",
			payload: `{"ipv6_enabled":true,"public_ipv6":"ff02::1"}`,
			want:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempDualStackState(t, tc.payload)
			t.Setenv(DualStackStateEnvVar, path)
			if got := (&SubService{}).activeDualStackIPv6(); got != tc.want {
				t.Fatalf("env activeDualStackIPv6() = %q, want %q", got, tc.want)
			}

			t.Setenv(DualStackStateEnvVar, "")
			svc := &SubService{dualStackStateFile: path}
			if got := svc.activeDualStackIPv6(); got != tc.want {
				t.Fatalf("field activeDualStackIPv6() = %q, want %q", got, tc.want)
			}
		})
	}

	// Missing file fails closed cleanly.
	t.Setenv(DualStackStateEnvVar, filepath.Join(t.TempDir(), "missing.json"))
	if got := (&SubService{}).activeDualStackIPv6(); got != "" {
		t.Fatalf("missing file activeDualStackIPv6() = %q, want empty", got)
	}
}

func TestAmneziaWGConfigText_BracketsIPv6Endpoint(t *testing.T) {
	serverPriv, serverPub := mustWireguardKeypair(t)
	clientPriv, _ := mustWireguardKeypair(t)
	server := &amneziawg.ServerSettings{
		PrivateKey:          serverPriv,
		PublicKey:           serverPub,
		MTU:                 1420,
		Jc:                  4,
		Jmin:                8,
		Jmax:                80,
		S1:                  15,
		S2:                  25,
		H1:                  "1001",
		H2:                  "1002",
		H3:                  "1003",
		H4:                  "1004",
		HeaderProtectionKey: "test-hpk-value",
	}
	client := &model.Client{
		Email:      "awg@example.com",
		PrivateKey: clientPriv,
		AllowedIPs: []string{"10.88.32.2/32"},
	}

	confV6 := amneziaWGConfigText(server, client, "2001:db8::2", 29177, "AWG [IPv6]")
	if !strings.Contains(confV6, "Endpoint = [2001:db8::2]:29177\n") && !strings.HasSuffix(confV6, "Endpoint = [2001:db8::2]:29177") {
		t.Fatalf("IPv6 Endpoint not bracketed in amneziaWGConfigText:\n%s", confV6)
	}
	if !strings.Contains(confV6, "# AWG [IPv6]\n") {
		t.Fatalf("remark missing in amneziaWGConfigText:\n%s", confV6)
	}

	confDomain := amneziaWGConfigText(server, client, "vpn.example.com", 29177, "AWG")
	if !strings.Contains(confDomain, "Endpoint = vpn.example.com:29177\n") && !strings.HasSuffix(confDomain, "Endpoint = vpn.example.com:29177") {
		t.Fatalf("domain Endpoint malformed in amneziaWGConfigText:\n%s", confDomain)
	}
}

func TestDualStackEmissionAcrossAllFormatsAndProtocols(t *testing.T) {
	const subId = "sub-dualstack-all"
	initSubDB(t)
	db := database.GetDB()

	statePath := writeTempDualStackState(t, `{"ipv6_enabled":true,"public_ipv6":"2001:db8::2","requested_mode":"auto","reason":"dual-stack active"}`)
	t.Setenv(DualStackStateEnvVar, statePath)

	wgServerPriv, _ := mustWireguardKeypair(t)
	wgClientPriv, _ := mustWireguardKeypair(t)
	awgServerPriv, awgServerPub := mustWireguardKeypair(t)
	awgClientPriv, _ := mustWireguardKeypair(t)

	type seedItem struct {
		id       int
		tag      string
		remark   string
		listen   string
		port     int
		proto    model.Protocol
		share    string
		strategy string
		sortIdx  int
		settings string
		stream   string
		client   model.Client
		nodeID   *int
	}

	nodeID := 77
	items := []seedItem{
		{
			id:       1,
			tag:      "VLESS-TLS-XHTTP-H2",
			remark:   "P1-XHTTP-TLS",
			listen:   "127.0.0.1",
			port:     19441,
			proto:    model.VLESS,
			sortIdx:  1,
			settings: `{"clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"c1@example.com","subId":"` + subId + `","enable":true}]}`,
			stream:   `{"network":"xhttp","security":"none","xhttpSettings":{"path":"/assets/stream-1234567890ab/","mode":"auto","xPaddingBytes":"100-1000"},"externalProxy":[{"forceTls":"tls","dest":"vpn.example.com","port":443,"sni":"vpn.example.com","alpn":["h2"],"fingerprint":"chrome"}]}`,
			client:   model.Client{Email: "c1@example.com", SubID: subId, ID: "11111111-1111-1111-1111-111111111111", Enable: true},
		},
		{
			id:       2,
			tag:      "VLESS-REALITY-VISION",
			remark:   "P3-Vision",
			listen:   "::",
			port:     9443,
			proto:    model.VLESS,
			strategy: "custom",
			share:    "vpn.example.com",
			sortIdx:  2,
			settings: `{"clients":[{"id":"22222222-2222-2222-2222-222222222222","email":"c2@example.com","subId":"` + subId + `","flow":"xtls-rprx-vision","enable":true}]}`,
			stream:   `{"network":"tcp","security":"reality","realitySettings":{"serverNames":["vpn.example.com"],"shortIds":["abcd"],"settings":{"publicKey":"pubk-1","fingerprint":"chrome"}}}`,
			client:   model.Client{Email: "c2@example.com", SubID: subId, ID: "22222222-2222-2222-2222-222222222222", Flow: "xtls-rprx-vision", Enable: true},
		},
		{
			id:       3,
			tag:      "HYSTERIA2",
			remark:   "HY2-443",
			listen:   "::",
			port:     443,
			proto:    model.Hysteria,
			strategy: "custom",
			share:    "vpn.example.com",
			sortIdx:  3,
			settings: `{"version":2,"clients":[{"auth":"hy2-secret","email":"c3@example.com","subId":"` + subId + `","enable":true}]}`,
			stream:   `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"vpn.example.com","alpn":["h3"]}}`,
			client:   model.Client{Email: "c3@example.com", SubID: subId, Auth: "hy2-secret", Enable: true},
		},
		{
			id:       4,
			tag:      "AMNEZIAWG-3.1",
			remark:   "AWG-31",
			listen:   "::",
			port:     29177,
			proto:    model.AmneziaWG,
			strategy: "custom",
			share:    "vpn.example.com",
			sortIdx:  4,
			settings: `{"server":{"privateKey":"` + awgServerPriv + `","publicKey":"` + awgServerPub + `","mtu":1420,"jc":4,"jmin":8,"jmax":80,"s1":15,"s2":25,"h1":"1001","h2":"1002","h3":"1003","h4":"1004","headerProtectionKey":"hpk-key"},"clients":[{"email":"c4@example.com","subId":"` + subId + `","privateKey":"` + awgClientPriv + `","allowedIPs":["10.88.32.2/32"],"enable":true}]}`,
			client:   model.Client{Email: "c4@example.com", SubID: subId, PrivateKey: awgClientPriv, Enable: true},
		},
		{
			id:       5,
			tag:      "WIREGUARD",
			remark:   "WG-Main",
			listen:   "::",
			port:     51820,
			proto:    model.WireGuard,
			strategy: "custom",
			share:    "vpn.example.com",
			sortIdx:  5,
			settings: `{"secretKey":"` + wgServerPriv + `","mtu":1420,"clients":[{"email":"c5@example.com","subId":"` + subId + `","privateKey":"` + wgClientPriv + `","allowedIPs":["10.89.8.2/32"],"enable":true}]}`,
			client:   model.Client{Email: "c5@example.com", SubID: subId, PrivateKey: wgClientPriv, Enable: true},
		},
		{
			id:       6,
			tag:      "VLESS-TLS-BLANK-SNI",
			remark:   "BlankSNI",
			listen:   "::",
			port:     8443,
			proto:    model.VLESS,
			strategy: "custom",
			share:    "vpn.example.com",
			sortIdx:  6,
			settings: `{"clients":[{"id":"66666666-6666-6666-6666-666666666666","email":"c6@example.com","subId":"` + subId + `","enable":true}]}`,
			stream:   `{"network":"tcp","security":"tls","tlsSettings":{}}`,
			client:   model.Client{Email: "c6@example.com", SubID: subId, ID: "66666666-6666-6666-6666-666666666666", Enable: true},
		},
		{
			id:       7,
			tag:      "REMOTE-NODE-VLESS",
			remark:   "RemoteNode",
			listen:   "::",
			port:     443,
			proto:    model.VLESS,
			strategy: "custom",
			share:    "ru1.example.com",
			sortIdx:  7,
			nodeID:   &nodeID,
			settings: `{"clients":[{"id":"77777777-7777-7777-7777-777777777777","email":"c7@example.com","subId":"` + subId + `","enable":true}]}`,
			stream:   `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"ru1.example.com"}}`,
			client:   model.Client{Email: "c7@example.com", SubID: subId, ID: "77777777-7777-7777-7777-777777777777", Enable: true},
		},
	}

	if err := db.Create(&model.Node{Id: nodeID, Name: "ru1", Address: "ru1.example.com"}).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}

	for _, it := range items {
		ib := &model.Inbound{
			Id:                it.id,
			UserId:            1,
			Tag:               it.tag,
			Remark:            it.remark,
			Enable:            true,
			Listen:            it.listen,
			Port:              it.port,
			Protocol:          it.proto,
			ShareAddrStrategy: it.strategy,
			ShareAddr:         it.share,
			Settings:          it.settings,
			StreamSettings:    it.stream,
			SubSortIndex:      it.sortIdx,
			NodeID:            it.nodeID,
		}
		if err := db.Create(ib).Error; err != nil {
			t.Fatalf("create inbound %s: %v", it.tag, err)
		}
		rec := &model.ClientRecord{
			Id:     it.id,
			Email:  it.client.Email,
			SubID:  subId,
			UUID:   it.client.ID,
			Auth:   it.client.Auth,
			Flow:   it.client.Flow,
			Enable: true,
		}
		if err := db.Create(rec).Error; err != nil {
			t.Fatalf("create client %s: %v", it.client.Email, err)
		}
		if err := db.Create(&model.ClientInbound{InboundId: ib.Id, ClientId: rec.Id}).Error; err != nil {
			t.Fatalf("create client_inbound %s: %v", it.client.Email, err)
		}
	}

	subSvc := NewSubService("")

	// 1. Raw / GetSubs
	subs, _, _, _, err := subSvc.GetSubs(subId, "sub.example.com")
	if err != nil {
		t.Fatalf("GetSubs: %v", err)
	}
	if len(subs) != 7 {
		t.Fatalf("GetSubs count = %d, want 7", len(subs))
	}
	// P1 (index 0): domain first, [2001:db8::2]:443 second, sni=vpn.example.com on both, distinct remarks
	p1Lines := splitLinkLines(subs[0])
	if len(p1Lines) != 2 {
		t.Fatalf("P1 lines = %d, want 2: %v", len(p1Lines), p1Lines)
	}
	uP1Dom, _ := url.Parse(p1Lines[0])
	uP1V6, _ := url.Parse(p1Lines[1])
	if uP1Dom.Host != "vpn.example.com:443" || uP1V6.Host != "[2001:db8::2]:443" {
		t.Fatalf("P1 hosts = [%q, %q], want [vpn.example.com:443, [2001:db8::2]:443]", uP1Dom.Host, uP1V6.Host)
	}
	if uP1V6.Query().Get("sni") != "vpn.example.com" || uP1V6.Query().Get("security") != "tls" {
		t.Fatalf("P1 IPv6 query = %v, want sni=vpn.example.com & security=tls", uP1V6.Query())
	}
	if !strings.HasSuffix(uP1V6.Fragment, "[IPv6]") {
		t.Fatalf("P1 IPv6 remark %q missing [IPv6] suffix", uP1V6.Fragment)
	}

	// P3 Vision (index 1): REALITY preserves serverName/sni on IPv6
	p3Lines := splitLinkLines(subs[1])
	if len(p3Lines) != 2 || !strings.Contains(p3Lines[1], "@[2001:db8::2]:9443") || !strings.Contains(p3Lines[1], "sni=vpn.example.com") {
		t.Fatalf("P3 Vision lines unexpected: %v", p3Lines)
	}

	// Hysteria2 (index 2)
	hyLines := splitLinkLines(subs[2])
	if len(hyLines) != 2 {
		t.Fatalf("HY2 lines = %d, want 2: %v", len(hyLines), hyLines)
	}
	uHyDom, _ := url.Parse(hyLines[0])
	uHyV6, _ := url.Parse(hyLines[1])
	if uHyDom.Host != "vpn.example.com:443" || uHyV6.Host != "[2001:db8::2]:443" || uHyV6.Query().Get("sni") != "vpn.example.com" {
		t.Fatalf("HY2 unexpected: dom=%q v6=%q", hyLines[0], hyLines[1])
	}
	if !strings.HasSuffix(uHyV6.Fragment, "[IPv6]") {
		t.Fatalf("HY2 IPv6 fragment = %q, want [IPv6] suffix", uHyV6.Fragment)
	}

	// AmneziaWG (index 3)
	awgLines := splitLinkLines(subs[3])
	if len(awgLines) != 2 {
		t.Fatalf("AWG lines = %d, want 2: %v", len(awgLines), awgLines)
	}
	awgConfDom := decodeAmneziaWGSubLink(t, awgLines[0])
	awgConfV6 := decodeAmneziaWGSubLink(t, awgLines[1])
	if !strings.Contains(awgConfDom, "Endpoint = vpn.example.com:29177") {
		t.Fatalf("AWG domain conf missing Endpoint:\n%s", awgConfDom)
	}
	if !strings.Contains(awgConfV6, "Endpoint = [2001:db8::2]:29177") || !strings.Contains(awgConfV6, "[IPv6]") {
		t.Fatalf("AWG IPv6 conf missing bracketed Endpoint or [IPv6] remark:\n%s", awgConfV6)
	}

	// WireGuard (index 4)
	wgLines := splitLinkLines(subs[4])
	if len(wgLines) != 2 {
		t.Fatalf("WG lines = %d, want 2: %v", len(wgLines), wgLines)
	}
	uWgDom, err := url.Parse(wgLines[0])
	if err != nil {
		t.Fatalf("parse WG domain link: %v", err)
	}
	uWgV6, err := url.Parse(wgLines[1])
	if err != nil {
		t.Fatalf("parse WG IPv6 link: %v", err)
	}
	if uWgDom.Host != "vpn.example.com:51820" || uWgV6.Host != "[2001:db8::2]:51820" || !strings.HasSuffix(uWgV6.Fragment, "[IPv6]") {
		t.Fatalf("WG lines unexpected: dom=%q (host=%q) v6=%q (host=%q frag=%q)", wgLines[0], uWgDom.Host, wgLines[1], uWgV6.Host, uWgV6.Fragment)
	}

	// Blank SNI TLS (index 5): IPv6 endpoint must carry sni=vpn.example.com, never IPv6
	blankSNILines := splitLinkLines(subs[5])
	if len(blankSNILines) != 2 {
		t.Fatalf("BlankSNI lines = %d, want 2", len(blankSNILines))
	}
	uBlankV6, _ := url.Parse(blankSNILines[1])
	if uBlankV6.Query().Get("sni") != "vpn.example.com" {
		t.Fatalf("BlankSNI IPv6 sni = %q, want vpn.example.com", uBlankV6.Query().Get("sni"))
	}

	// Remote node (index 6, NodeID != nil): must NOT expand with panel's IPv6
	if lines := splitLinkLines(subs[6]); len(lines) != 1 || strings.Contains(subs[6], "2001:db8::2") {
		t.Fatalf("remote node inbound must not expand with panel IPv6: %v", subs[6])
	}

	// 2. Xray JSON (/json/)
	jsonSvc := NewSubJsonService("", "", "", "", subSvc)
	jsonOut, _, err := jsonSvc.GetJson(subId, "sub.example.com", true)
	if err != nil {
		t.Fatalf("GetJson: %v", err)
	}
	docs := parseSubJsonDocs(t, jsonOut)
	// 5 local dual-stack protocols (excluding AmneziaWG -> 5*2 = 10) + 1 remote node = 11 docs
	if len(docs) != 11 {
		t.Fatalf("JSON docs = %d, want 11:\n%s", len(docs), jsonOut)
	}
	// Check P1 domain & bare IPv6 address + SNI preserved
	if addr := docs[0]["outbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["address"]; addr != "vpn.example.com" {
		t.Fatalf("JSON P1[0] address = %v, want vpn.example.com", addr)
	}
	p1v6Out := docs[1]["outbounds"].([]any)[0].(map[string]any)
	if addr := p1v6Out["settings"].(map[string]any)["address"]; addr != "2001:db8::2" {
		t.Fatalf("JSON P1[1] address = %v, want bare 2001:db8::2", addr)
	}
	if sni := p1v6Out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["serverName"]; sni != "vpn.example.com" {
		t.Fatalf("JSON P1[1] serverName = %v, want vpn.example.com", sni)
	}
	if rem, _ := docs[1]["remarks"].(string); !strings.HasSuffix(rem, "[IPv6]") {
		t.Fatalf("JSON P1[1] remarks = %q, want [IPv6] suffix", rem)
	}
	// Check HY2 bare IPv6 address + SNI
	hyV6Out := docs[5]["outbounds"].([]any)[0].(map[string]any)
	if hyV6Out["protocol"] != "hysteria" || hyV6Out["settings"].(map[string]any)["address"] != "2001:db8::2" {
		t.Fatalf("JSON HY2[1] unexpected: %#v", hyV6Out)
	}
	// Check WireGuard bracketed endpoint in Xray JSON
	wgV6Out := docs[7]["outbounds"].([]any)[0].(map[string]any)
	if ep := wgV6Out["settings"].(map[string]any)["peers"].([]any)[0].(map[string]any)["endpoint"]; ep != "[2001:db8::2]:51820" {
		t.Fatalf("JSON WG[1] endpoint = %v, want [2001:db8::2]:51820", ep)
	}
	// Check BlankSNI JSON IPv6 has serverName = vpn.example.com
	blankV6Out := docs[9]["outbounds"].([]any)[0].(map[string]any)
	if sni := blankV6Out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["serverName"]; sni != "vpn.example.com" {
		t.Fatalf("JSON BlankSNI[1] serverName = %v, want vpn.example.com", sni)
	}
	// Verify amneziawg remained skipped
	if strings.Contains(jsonOut, `"amneziawg"`) {
		t.Fatalf("amneziawg must stay skipped in Xray JSON")
	}

	// 3. Clash / Mihomo (/clash/)
	seedFakeRoscomvpnCache(t)
	clashSvc := NewSubClashService(false, "", false, subSvc)
	clashYAML, _, err := clashSvc.GetClashWithOptions(subId, "sub.example.com", "smart", "https://sub.example.com/sub/roscomvpn/")
	if err != nil {
		t.Fatalf("GetClashWithOptions: %v", err)
	}
	var clashDoc map[string]any
	if err := yaml.Unmarshal([]byte(clashYAML), &clashDoc); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	proxies, _ := clashDoc["proxies"].([]any)
	// 6 local dual-stack (including AmneziaWG -> 6*2 = 12) + 1 remote = 13 proxies
	if len(proxies) != 13 {
		t.Fatalf("Clash proxies = %d, want 13:\n%s", len(proxies), clashYAML)
	}
	// Spot check P1 domain + IPv6, HY2 IPv6, AWG IPv6, WG IPv6, BlankSNI IPv6
	checkProxy := func(idx int, wantType, wantServer, wantSNI string, wantV6Suffix bool) {
		t.Helper()
		p, _ := proxies[idx].(map[string]any)
		if p["type"] != wantType {
			t.Fatalf("proxy[%d].type = %v, want %s", idx, p["type"], wantType)
		}
		if p["server"] != wantServer {
			t.Fatalf("proxy[%d].server = %v, want %s", idx, p["server"], wantServer)
		}
		if wantSNI != "" {
			sni := p["servername"]
			if sni == nil {
				sni = p["sni"]
			}
			if sni != wantSNI {
				t.Fatalf("proxy[%d] sni/servername = %v, want %s", idx, sni, wantSNI)
			}
		}
		name, _ := p["name"].(string)
		if wantV6Suffix && !strings.HasSuffix(name, "[IPv6]") {
			t.Fatalf("proxy[%d].name = %q, want [IPv6] suffix", idx, name)
		}
	}
	checkProxy(0, "vless", "vpn.example.com", "vpn.example.com", false)
	checkProxy(1, "vless", "2001:db8::2", "vpn.example.com", true)
	checkProxy(2, "vless", "vpn.example.com", "vpn.example.com", false)
	checkProxy(3, "vless", "2001:db8::2", "vpn.example.com", true)
	checkProxy(4, "hysteria2", "vpn.example.com", "vpn.example.com", false)
	checkProxy(5, "hysteria2", "2001:db8::2", "vpn.example.com", true)
	checkProxy(6, "wireguard", "vpn.example.com", "", false) // AmneziaWG renders as type=wireguard
	checkProxy(7, "wireguard", "2001:db8::2", "", true)
	checkProxy(8, "wireguard", "vpn.example.com", "", false) // WireGuard
	checkProxy(9, "wireguard", "2001:db8::2", "", true)
	checkProxy(10, "vless", "vpn.example.com", "vpn.example.com", false) // BlankSNI
	checkProxy(11, "vless", "2001:db8::2", "vpn.example.com", true)
	checkProxy(12, "vless", "ru1.example.com", "ru1.example.com", false)

	// 4. Dual-Stack disabled -> single endpoint per inbound
	disabledPath := writeTempDualStackState(t, `{"ipv6_enabled":false,"public_ipv6":"2001:db8::2"}`)
	t.Setenv(DualStackStateEnvVar, disabledPath)
	subsDisabled, _, _, _, err := subSvc.GetSubs(subId, "sub.example.com")
	if err != nil {
		t.Fatalf("GetSubs disabled: %v", err)
	}
	for i, s := range subsDisabled {
		if strings.Contains(s, "2001:db8::2") {
			t.Fatalf("disabled Dual-Stack emitted IPv6 at index %d: %s", i, s)
		}
	}
}

func TestDualStackSkipsHostEndpointsAndNonDualStackProtocols(t *testing.T) {
	const subId = "sub-host-iso"
	initSubDB(t)
	db := database.GetDB()
	t.Setenv(DualStackStateEnvVar, writeTempDualStackState(t, `{"ipv6_enabled":true,"public_ipv6":"2001:db8::2"}`))

	ibVless := &model.Inbound{
		Id: 1, UserId: 1, Tag: "vless-host", Remark: "WithHost", Enable: true,
		Listen: "::", Port: 443, Protocol: model.VLESS, SubSortIndex: 1,
		Settings:       `{"clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u@example.com","subId":"` + subId + `","enable":true}]}`,
		StreamSettings: `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"cdn.example.com"}}`,
	}
	ibMTProto := &model.Inbound{
		Id: 2, UserId: 1, Tag: "mtp", Remark: "MTP", Enable: true,
		Listen: "::", Port: 8443, Protocol: model.MTProto, ShareAddrStrategy: "custom", ShareAddr: "vpn.example.com", SubSortIndex: 2,
		Settings: `{"clients":[{"email":"u2@example.com","subId":"` + subId + `","secret":"dd00000000000000000000000000000000","enable":true}]}`,
	}
	for _, ib := range []*model.Inbound{ibVless, ibMTProto} {
		if err := db.Create(ib).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&model.Host{Id: 1, InboundId: 1, Remark: "CDN", Address: "cdn.example.com", Port: 443, Security: "tls", Sni: "cdn.example.com"}).Error; err != nil {
		t.Fatal(err)
	}
	for i, em := range []string{"u@example.com", "u2@example.com"} {
		rec := &model.ClientRecord{Id: i + 1, Email: em, SubID: subId, UUID: "11111111-1111-1111-1111-111111111111", Enable: true}
		if err := db.Create(rec).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&model.ClientInbound{InboundId: i + 1, ClientId: rec.Id}).Error; err != nil {
			t.Fatal(err)
		}
	}

	subs, _, _, _, err := NewSubService("").GetSubs(subId, "sub.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range subs {
		if strings.Contains(s, "2001:db8::2") {
			t.Fatalf("Host-backed or MTProto inbound must not auto-append IPv6: %s", s)
		}
	}
}

func TestSubSortIndex1To7PreservedAcrossHappIncyRawClashAndJson(t *testing.T) {
	const subId = "sub-sort-1-7"
	initSubDB(t)
	seedFakeRoscomvpnCache(t)
	db := database.GetDB()
	t.Setenv(DualStackStateEnvVar, writeTempDualStackState(t, `{"ipv6_enabled":true,"public_ipv6":"2001:db8::2"}`))

	wgServerPriv, _ := mustWireguardKeypair(t)
	wgClientPriv, _ := mustWireguardKeypair(t)
	awgServerPriv, awgServerPub := mustWireguardKeypair(t)
	awgClientPriv, _ := mustWireguardKeypair(t)

	// Seed inbounds 7 down to 1 so DB creation order and linkPriorityRank both disagree with SubSortIndex 1..7.
	seed := []struct {
		id      int
		sortIdx int
		tag     string
		remark  string
		port    int
		proto   model.Protocol
		stream  string
		setting string
		email   string
		uuid    string
		auth    string
		flow    string
		priv    string
	}{
		{
			id: 7, sortIdx: 7, tag: "WG-7", remark: "07-WireGuard", port: 51820, proto: model.WireGuard,
			setting: `{"secretKey":"` + wgServerPriv + `","mtu":1420,"clients":[{"email":"e7@test","subId":"` + subId + `","privateKey":"` + wgClientPriv + `","allowedIPs":["10.89.8.2/32"],"enable":true}]}`,
			email:   "e7@test", priv: wgClientPriv,
		},
		{
			id: 6, sortIdx: 6, tag: "XHTTP-REALITY-6", remark: "06-VLESS-XHTTP-REALITY", port: 8443, proto: model.VLESS,
			stream:  `{"network":"xhttp","security":"reality","xhttpSettings":{"path":"/p0","mode":"auto"},"realitySettings":{"serverNames":["vpn.example.com"],"shortIds":["aa"],"settings":{"publicKey":"pub0"}}}`,
			setting: `{"clients":[{"id":"66666666-6666-6666-6666-666666666666","email":"e6@test","subId":"` + subId + `","enable":true}]}`,
			email:   "e6@test", uuid: "66666666-6666-6666-6666-666666666666",
		},
		{
			id: 5, sortIdx: 5, tag: "AWG-5", remark: "05-AmneziaWG", port: 29177, proto: model.AmneziaWG,
			setting: `{"server":{"privateKey":"` + awgServerPriv + `","publicKey":"` + awgServerPub + `","mtu":1420,"jc":4,"jmin":8,"jmax":80,"s1":15,"s2":25,"h1":"1","h2":"2","h3":"3","h4":"4","headerProtectionKey":"hpk"},"clients":[{"email":"e5@test","subId":"` + subId + `","privateKey":"` + awgClientPriv + `","allowedIPs":["10.88.32.2/32"],"enable":true}]}`,
			email:   "e5@test", priv: awgClientPriv,
		},
		{
			id: 4, sortIdx: 4, tag: "HY2-4", remark: "04-Hysteria2", port: 443, proto: model.Hysteria,
			stream:  `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"vpn.example.com","alpn":["h3"]}}`,
			setting: `{"version":2,"clients":[{"auth":"hy2auth","email":"e4@test","subId":"` + subId + `","enable":true}]}`,
			email:   "e4@test", auth: "hy2auth",
		},
		{
			id: 3, sortIdx: 3, tag: "VISION-3", remark: "03-Vision", port: 9443, proto: model.VLESS,
			stream:  `{"network":"tcp","security":"reality","realitySettings":{"serverNames":["vpn.example.com"],"shortIds":["bb"],"settings":{"publicKey":"pub3"}}}`,
			setting: `{"clients":[{"id":"33333333-3333-3333-3333-333333333333","email":"e3@test","subId":"` + subId + `","flow":"xtls-rprx-vision","enable":true}]}`,
			email:   "e3@test", uuid: "33333333-3333-3333-3333-333333333333", flow: "xtls-rprx-vision",
		},
		{
			id: 2, sortIdx: 2, tag: "H2FLOW-2", remark: "02-h2Flow", port: 10443, proto: model.VLESS,
			stream:  `{"network":"xhttp","security":"reality","xhttpSettings":{"path":"/h2f","mode":"auto","h2Flow":{"enabled":true}},"realitySettings":{"serverNames":["vpn.example.com"],"shortIds":["cc"],"settings":{"publicKey":"pub2"}}}`,
			setting: `{"clients":[{"id":"22222222-2222-2222-2222-222222222222","email":"e2@test","subId":"` + subId + `","enable":true}]}`,
			email:   "e2@test", uuid: "22222222-2222-2222-2222-222222222222",
		},
		{
			id: 1, sortIdx: 1, tag: "XHTTP-TLS-1", remark: "01-VLESS-XHTTP-TLS", port: 19441, proto: model.VLESS,
			stream:  `{"network":"xhttp","security":"none","xhttpSettings":{"path":"/p1","mode":"auto"},"externalProxy":[{"forceTls":"tls","dest":"vpn.example.com","port":443,"sni":"vpn.example.com"}]}`,
			setting: `{"clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"e1@test","subId":"` + subId + `","enable":true}]}`,
			email:   "e1@test", uuid: "11111111-1111-1111-1111-111111111111",
		},
	}

	for _, it := range seed {
		ib := &model.Inbound{
			Id: it.id, UserId: 1, Tag: it.tag, Remark: it.remark, Enable: true,
			Listen: "::", Port: it.port, Protocol: it.proto,
			ShareAddrStrategy: "custom", ShareAddr: "vpn.example.com",
			Settings: it.setting, StreamSettings: it.stream, SubSortIndex: it.sortIdx,
		}
		if err := db.Create(ib).Error; err != nil {
			t.Fatal(err)
		}
		rec := &model.ClientRecord{
			Id: it.id, Email: it.email, SubID: subId,
			UUID: it.uuid, Auth: it.auth, Flow: it.flow, Enable: true,
		}
		if err := db.Create(rec).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&model.ClientInbound{InboundId: ib.Id, ClientId: rec.Id}).Error; err != nil {
			t.Fatal(err)
		}
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	NewSUBController(router.Group("/"),
		WithSUBEncryption(false),
		WithSUBClashEnabled(true),
		WithSUBJsonEnabled(true),
	)

	// 1. Happ
	wHapp := httptest.NewRecorder()
	reqHapp := httptest.NewRequest(http.MethodGet, "https://sub.example.com/sub/"+subId, nil)
	reqHapp.Header.Set("User-Agent", "Happ/2.2.0")
	router.ServeHTTP(wHapp, reqHapp)
	if wHapp.Code != http.StatusOK {
		t.Fatalf("Happ status = %d", wHapp.Code)
	}
	happLines := splitLinkLines(wHapp.Body.String())
	if len(happLines) != 14 {
		t.Fatalf("Happ lines = %d, want 14 (7 protocols * 2):\n%s", len(happLines), wHapp.Body.String())
	}
	wantPrefixes := []string{
		"01-VLESS-XHTTP-TLS", "02-h2Flow", "03-Vision", "04-Hysteria2",
		"05-AmneziaWG", "06-VLESS-XHTTP-REALITY", "07-WireGuard",
	}
	for i, wantName := range wantPrefixes {
		domLine := happLines[i*2]
		v6Line := happLines[i*2+1]
		if i == 4 {
			domConf := decodeAmneziaWGSubLink(t, domLine)
			v6Conf := decodeAmneziaWGSubLink(t, v6Line)
			if !strings.Contains(domConf, wantName) || !strings.Contains(v6Conf, wantName) || !strings.Contains(v6Conf, "[IPv6]") {
				t.Fatalf("Happ slot 5 (AWG) mismatch:\n%s\n---\n%s", domConf, v6Conf)
			}
			continue
		}
		uDom, err := url.Parse(domLine)
		if err != nil {
			t.Fatalf("parse domain link %d: %v", i+1, err)
		}
		uV6, err := url.Parse(v6Line)
		if err != nil {
			t.Fatalf("parse IPv6 link %d: %v", i+1, err)
		}
		if !strings.Contains(uDom.Fragment, wantName) || !strings.Contains(uV6.Fragment, wantName) || !strings.HasSuffix(uV6.Fragment, "[IPv6]") {
			t.Fatalf("Happ slot %d mismatch: want %q, got frags [%q, %q] (raw [%q, %q])", i+1, wantName, uDom.Fragment, uV6.Fragment, domLine, v6Line)
		}
		if !strings.Contains(v6Line, "[2001:db8::2]") {
			t.Fatalf("Happ slot %d second line must be IPv6, got %q", i+1, v6Line)
		}
	}

	// 2. Incy
	wIncy := httptest.NewRecorder()
	reqIncy := httptest.NewRequest(http.MethodGet, "https://sub.example.com/sub/"+subId, nil)
	reqIncy.Header.Set("User-Agent", "INCY/1.0/ios")
	router.ServeHTTP(wIncy, reqIncy)
	if wIncy.Code != http.StatusOK {
		t.Fatalf("Incy status = %d", wIncy.Code)
	}
	incyLines := splitLinkLines(wIncy.Body.String())
	if len(incyLines) < 14 || !strings.Contains(incyLines[0], "01-VLESS-XHTTP-TLS") || !strings.Contains(incyLines[2], "02-h2Flow") {
		t.Fatalf("Incy ordering wrong: %v", incyLines)
	}

	// 3. Clash Smart Mode
	wClash := httptest.NewRecorder()
	router.ServeHTTP(wClash, httptest.NewRequest(http.MethodGet, "https://sub.example.com/clash/"+subId, nil))
	if wClash.Code != http.StatusOK {
		t.Fatalf("Clash status = %d", wClash.Code)
	}
	var clashDoc map[string]any
	if err := yaml.Unmarshal(wClash.Body.Bytes(), &clashDoc); err != nil {
		t.Fatalf("Clash YAML parse: %v", err)
	}
	clashProxies, _ := clashDoc["proxies"].([]any)
	if len(clashProxies) != 14 {
		t.Fatalf("Clash proxies = %d, want 14", len(clashProxies))
	}
	for i, wantName := range wantPrefixes {
		nDom, _ := clashProxies[i*2].(map[string]any)["name"].(string)
		nV6, _ := clashProxies[i*2+1].(map[string]any)["name"].(string)
		if !strings.HasPrefix(nDom, wantName) || !strings.HasPrefix(nV6, wantName) || !strings.HasSuffix(nV6, "[IPv6]") {
			t.Fatalf("Clash slot %d order mismatch: got [%q, %q], want %q", i+1, nDom, nV6, wantName)
		}
	}

	// 4. Xray JSON
	wJson := httptest.NewRecorder()
	router.ServeHTTP(wJson, httptest.NewRequest(http.MethodGet, "https://sub.example.com/json/"+subId, nil))
	if wJson.Code != http.StatusOK {
		t.Fatalf("JSON status = %d", wJson.Code)
	}
	jsonDocs := parseSubJsonDocs(t, wJson.Body.String())
	// 6 protocols (AmneziaWG skipped) * 2 = 12 docs
	if len(jsonDocs) != 12 {
		t.Fatalf("JSON docs = %d, want 12", len(jsonDocs))
	}
	wantJsonPrefixes := []string{
		"01-VLESS-XHTTP-TLS", "02-h2Flow", "03-Vision", "04-Hysteria2",
		"06-VLESS-XHTTP-REALITY", "07-WireGuard",
	}
	for i, wantName := range wantJsonPrefixes {
		rDom, _ := jsonDocs[i*2]["remarks"].(string)
		rV6, _ := jsonDocs[i*2+1]["remarks"].(string)
		if !strings.HasPrefix(rDom, wantName) || !strings.HasPrefix(rV6, wantName) || !strings.HasSuffix(rV6, "[IPv6]") {
			t.Fatalf("JSON slot %d order mismatch: got [%q, %q], want %q", i+1, rDom, rV6, wantName)
		}
	}
}

func TestBuildXhttpExtra_H2FlowAndMuxKeepAlive(t *testing.T) {
	extra := buildXhttpExtra(map[string]any{
		"mode": "auto",
		"h2Flow": map[string]any{
			"enabled":                    true,
			"maxStreamReceiveWindow":     float64(6291456),
			"maxConnectionReceiveWindow": float64(16777216),
			"maxConnectionSendWindow":    float64(4194304),
			"queueCuts":                  true,
		},
		"muxKeepAliveSecs":  "25-45",
		"muxKeepAliveBytes": "64-256",
	})
	if extra == nil {
		t.Fatal("expected non-nil extra")
	}
	h2f, ok := extra["h2Flow"].(map[string]any)
	if !ok || h2f["enabled"] != true || h2f["queueCuts"] != true {
		t.Fatalf("h2Flow object missing/invalid: %#v", extra["h2Flow"])
	}
	if extra["muxKeepAliveSecs"] != "25-45" {
		t.Fatalf("muxKeepAliveSecs = %#v, want 25-45", extra["muxKeepAliveSecs"])
	}
	if extra["muxKeepAliveBytes"] != "64-256" {
		t.Fatalf("muxKeepAliveBytes = %#v, want 64-256", extra["muxKeepAliveBytes"])
	}

	// Bool true and numeric muxKeepAlive*
	extraBool := buildXhttpExtra(map[string]any{
		"h2Flow":            true,
		"muxKeepAliveSecs":  float64(30),
		"muxKeepAliveBytes": float64(128),
	})
	if extraBool["h2Flow"] != true || extraBool["muxKeepAliveSecs"] != float64(30) || extraBool["muxKeepAliveBytes"] != float64(128) {
		t.Fatalf("bool/numeric extra mismatch: %#v", extraBool)
	}

	// Disabled / zero / empty omitted
	extraEmpty := buildXhttpExtra(map[string]any{
		"h2Flow":            false,
		"muxKeepAliveSecs":  "",
		"muxKeepAliveBytes": float64(0),
	})
	if extraEmpty != nil {
		t.Fatalf("empty/false fields must omit extra, got %#v", extraEmpty)
	}
}

func TestApplyGlobalFinalMask_DoesNotLeakOntoHysteria2(t *testing.T) {
	const subId = "sub-fm-hy2"
	initSubDB(t)
	db := database.GetDB()

	finalMask := `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"6-98","delay":"10-20"}}]}`

	// 1. VLESS P1 (security=none + externalProxy forceTls=tls + network=xhttp) MUST receive finalmask.tcp
	ibP1 := &model.Inbound{
		Id: 1, UserId: 1, Tag: "P1", Remark: "P1", Enable: true,
		Listen: "127.0.0.1", Port: 19441, Protocol: model.VLESS, SubSortIndex: 1,
		Settings:       `{"clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"p1@test","subId":"` + subId + `","enable":true}]}`,
		StreamSettings: `{"network":"xhttp","security":"none","externalProxy":[{"forceTls":"tls","dest":"vpn.example.com","port":443,"sni":"vpn.example.com"}]}`,
	}
	// 2. Hysteria2 with explicit network="hysteria"
	ibHyExplicit := &model.Inbound{
		Id: 2, UserId: 1, Tag: "HY2-EXPLICIT", Remark: "HY2-Explicit", Enable: true,
		Listen: "::", Port: 443, Protocol: model.Hysteria, ShareAddrStrategy: "custom", ShareAddr: "vpn.example.com", SubSortIndex: 2,
		Settings:       `{"version":2,"clients":[{"auth":"secret1","email":"hy1@test","subId":"` + subId + `","enable":true}]}`,
		StreamSettings: `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"vpn.example.com","alpn":["h3"]}}`,
	}
	// 3. Hysteria2 with omitted network (empty string in StreamSettings)
	ibHyOmitted := &model.Inbound{
		Id: 3, UserId: 1, Tag: "HY2-OMITTED", Remark: "HY2-Omitted", Enable: true,
		Listen: "::", Port: 24443, Protocol: model.Hysteria, ShareAddrStrategy: "custom", ShareAddr: "vpn.example.com", SubSortIndex: 3,
		Settings:       `{"version":2,"clients":[{"auth":"secret2","email":"hy2@test","subId":"` + subId + `","enable":true}]}`,
		StreamSettings: `{"security":"tls","tlsSettings":{"serverName":"vpn.example.com","alpn":["h3"]}}`,
	}
	for _, ib := range []*model.Inbound{ibP1, ibHyExplicit, ibHyOmitted} {
		if err := db.Create(ib).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i, em := range []string{"p1@test", "hy1@test", "hy2@test"} {
		rec := &model.ClientRecord{Id: i + 1, Email: em, SubID: subId, UUID: "11111111-1111-1111-1111-111111111111", Auth: "secret1", Enable: true}
		if err := db.Create(rec).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&model.ClientInbound{InboundId: i + 1, ClientId: rec.Id}).Error; err != nil {
			t.Fatal(err)
		}
	}

	jsonSvc := NewSubJsonService("", "", finalMask, "", NewSubService(""))
	out, _, err := jsonSvc.GetJson(subId, "sub.example.com", true)
	if err != nil {
		t.Fatalf("GetJson: %v", err)
	}
	docs := parseSubJsonDocs(t, out)
	if len(docs) != 3 {
		t.Fatalf("docs = %d, want 3:\n%s", len(docs), out)
	}

	p1Stream := docs[0]["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
	if fm, _ := p1Stream["finalmask"].(map[string]any); fm == nil || fm["tcp"] == nil {
		t.Fatalf("P1 XHTTP missing global tcp finalmask: %#v", p1Stream)
	}

	for _, idx := range []int{1, 2} {
		hyStream := docs[idx]["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
		if fm, has := hyStream["finalmask"].(map[string]any); has && fm["tcp"] != nil {
			t.Fatalf("Hysteria2 doc[%d] leaked tcp finalmask: %#v", idx, fm)
		}
	}

	// Defense-in-depth inside genHy: even if newStream arrives with a tcp finalmask, genHy strips it.
	hyOutRaw := jsonSvc.genHy(ibHyOmitted, map[string]any{
		"finalmask": map[string]any{
			"tcp": []any{map[string]any{"type": "fragment"}},
		},
	}, model.Client{Email: "hy2@test", Auth: "secret2"}, "")
	var hyOut map[string]any
	if err := json.Unmarshal(hyOutRaw, &hyOut); err != nil {
		t.Fatal(err)
	}
	if _, hasFM := hyOut["streamSettings"].(map[string]any)["finalmask"]; hasFM {
		t.Fatalf("genHy did not strip tcp finalmask: %s", string(hyOutRaw))
	}
}

func TestOpenVPNStaysIPv4OnlyUnderDualStack(t *testing.T) {
	initSubOpenVPNTestDB(t)
	db := database.GetDB()
	t.Setenv(DualStackStateEnvVar, writeTempDualStackState(t, `{"ipv6_enabled":true,"public_ipv6":"2001:db8::2"}`))

	settings := openvpn.InboundSettings{
		Subnet:      "10.8.0.0/24",
		DNS:         []string{"1.1.1.1", "8.8.8.8"},
		TLSMode:     "tls-crypt",
		DataCiphers: openvpn.DefaultDataCiphers,
		Clients: []openvpn.ClientSettings{
			{Email: "ovpn-user", Enable: true, SubID: "sub-ovpn-ds"},
		},
	}
	if _, err := openvpn.EnsureInboundPKI(&settings, "in-41194-udp"); err != nil {
		t.Fatal(err)
	}
	rawSettings, _ := json.Marshal(settings)
	ib := &model.Inbound{
		UserId: 1, Enable: true, Protocol: model.OpenVPN, Port: 41194, Tag: "in-41194-udp",
		Remark: "OpenVPN", ShareAddrStrategy: "custom", ShareAddr: "vpn.example.com",
		Settings: string(rawSettings),
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatal(err)
	}
	rec := &model.ClientRecord{Email: "ovpn-user", SubID: "sub-ovpn-ds", Enable: true}
	if err := db.Create(rec).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ClientInbound{InboundId: ib.Id, ClientId: rec.Id}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&xray.ClientTraffic{InboundId: ib.Id, Enable: true, Email: "ovpn-user"}).Error; err != nil {
		t.Fatal(err)
	}

	email, ovpn, status, err := NewSubService("").ResolveOpenVPNProfile("sub-ovpn-ds", "vpn.example.com")
	if err != nil || status != http.StatusOK || email != "ovpn-user" {
		t.Fatalf("ResolveOpenVPNProfile: email=%q status=%d err=%v", email, status, err)
	}
	if !strings.Contains(ovpn, "remote vpn.example.com 41194") {
		t.Fatalf("OpenVPN profile missing IPv4/domain remote:\n%s", ovpn)
	}
	if strings.Contains(ovpn, "2001:db8::2") || strings.Contains(ovpn, "udp6") {
		t.Fatalf("OpenVPN profile must remain IPv4-only under Dual-Stack:\n%s", ovpn)
	}
}

func TestDedicatedIPv6Inbounds_SubscriptionURIBracketingAndNoDuplication(t *testing.T) {
	initSubOpenVPNTestDB(t)
	db := database.GetDB()
	t.Setenv(DualStackStateEnvVar, writeTempDualStackState(t, `{"ipv6_enabled":true,"public_ipv6":"2001:db8::10"}`))

	const subId = "sub-dedicated-v6"
	visionStream := `{"network":"tcp","security":"reality","realitySettings":{"serverNames":["example.com"],"shortIds":["0123456789abcdef"],"settings":{"publicKey":"pub-v6","fingerprint":"chrome","spiderX":"/"}}}`
	xhttpStream := `{"network":"xhttp","security":"reality","xhttpSettings":{"host":"example.com","path":"/xhttp-v6/","mode":"stream-up"},"realitySettings":{"serverNames":["example.com"],"shortIds":["fedcba9876543210"],"settings":{"publicKey":"pub-v6","fingerprint":"chrome","spiderX":"/"}}}`

	inbounds := []*model.Inbound{
		{
			UserId: 1, Enable: true, Protocol: model.VLESS, Port: 20443,
			Listen: "2001:db8::10", Tag: "VLESS-REALITY-VISION-IPV6",
			Remark: "🌐 ⚡ VLESS REALITY Vision [IPv6]",
			ShareAddrStrategy: "custom", ShareAddr: "2001:db8::10",
			SubSortIndex: 9,
			Settings: `{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"starter-reality-vision-v6","flow":"xtls-rprx-vision","subId":"` + subId + `","enable":true}],"decryption":"none"}`,
			StreamSettings: visionStream,
		},
		{
			UserId: 1, Enable: true, Protocol: model.VLESS, Port: 20444,
			Listen: "2001:db8::10", Tag: "VLESS-REALITY-XHTTP-H2-IPV6",
			Remark: "🌐 🚀 VLESS XHTTP REALITY [IPv6]",
			ShareAddrStrategy: "custom", ShareAddr: "2001:db8::10",
			DisableFlow: true, SubSortIndex: 10,
			Settings: `{"clients":[{"id":"22222222-2222-4222-8222-222222222222","email":"starter-xhttp-reality-v6","flow":"","subId":"` + subId + `","enable":true}],"decryption":"none"}`,
			StreamSettings: xhttpStream,
		},
	}

	for i, ib := range inbounds {
		if err := db.Create(ib).Error; err != nil {
			t.Fatalf("create inbound %d: %v", i, err)
		}
		email := "starter-reality-vision-v6"
		uid := "11111111-1111-4111-8111-111111111111"
		flow := "xtls-rprx-vision"
		if i == 1 {
			email = "starter-xhttp-reality-v6"
			uid = "22222222-2222-4222-8222-222222222222"
			flow = ""
		}
		rec := &model.ClientRecord{Email: email, SubID: subId, UUID: uid, Flow: flow, Enable: true}
		if err := db.Create(rec).Error; err != nil {
			t.Fatalf("create client %d: %v", i, err)
		}
		if err := db.Create(&model.ClientInbound{InboundId: ib.Id, ClientId: rec.Id, FlowOverride: flow}).Error; err != nil {
			t.Fatalf("create link %d: %v", i, err)
		}
		if err := db.Create(&xray.ClientTraffic{InboundId: ib.Id, Enable: true, Email: email}).Error; err != nil {
			t.Fatalf("create traffic %d: %v", i, err)
		}
	}

	subSvc := NewSubService("")
	links, _, _, _, err := subSvc.GetSubs(subId, "example.com")
	if err != nil {
		t.Fatalf("GetSubs: %v", err)
	}
	if len(links) != 2 {
		t.Fatalf("got %d links, want 2 (dedicated IPv6 inbounds must not be duplicated):\n%s", len(links), strings.Join(links, "\n"))
	}
	if !strings.Contains(links[0], "@[2001:db8::10]:20443?") || !strings.Contains(links[0], "flow=xtls-rprx-vision") {
		t.Fatalf("unexpected Vision IPv6 link: %s", links[0])
	}
	if !strings.Contains(links[1], "@[2001:db8::10]:20444?") || !strings.Contains(links[1], "type=xhttp") {
		t.Fatalf("unexpected XHTTP IPv6 link: %s", links[1])
	}
	for idx, link := range links {
		parsed, parseErr := url.Parse(link)
		if parseErr != nil {
			t.Fatalf("link[%d] invalid URI: %v", idx, parseErr)
		}
		if parsed.Hostname() != "2001:db8::10" {
			t.Fatalf("link[%d] host = %q, want 2001:db8::10 (must not fall back to domain A record)", idx, parsed.Hostname())
		}
	}
}
