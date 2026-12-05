package sub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func initSubOpenVPNTestDB(t *testing.T) {
	t.Helper()
	dbPath := t.TempDir() + "/sub-ovpn.db"
	if err := database.InitDB(dbPath); err != nil {
		t.Fatalf("InitDB failed: %v", err)
	}
	t.Cleanup(func() {
		_ = database.CloseDB()
	})
}

func TestOpenVPNExcludedFromXraySubscriptionsAndServedOnOvpnEndpoint(t *testing.T) {
	initSubOpenVPNTestDB(t)
	db := database.GetDB()

	settings := openvpn.InboundSettings{
		Subnet:      "10.8.0.0/24",
		DNS:         []string{"1.1.1.1", "8.8.8.8"},
		TLSMode:     "tls-crypt",
		DataCiphers: openvpn.DefaultDataCiphers,
		Clients: []openvpn.ClientSettings{
			{Email: "node-01-ovpn-main", Enable: true, SubID: "subovpn01"},
			{Email: "disabled-user", Enable: false, SubID: "subovpn02"},
			{Email: "expired-user", Enable: true, SubID: "subovpn03", ExpiryTime: time.Now().Add(-time.Hour).UnixMilli()},
			{Email: "depleted-user", Enable: true, SubID: "subovpn04", TotalGB: 1000},
			{Email: "🛡️ vpn-emoji", Enable: true, SubID: "subovpn05"},
		},
	}
	if _, err := openvpn.EnsureInboundPKI(&settings, "in-41194-udp"); err != nil {
		t.Fatalf("EnsureInboundPKI: %v", err)
	}
	rawSettings, err := json.Marshal(settings)
	if err != nil {
		t.Fatalf("Marshal settings: %v", err)
	}

	ib := &model.Inbound{
		UserId:            1,
		Enable:            true,
		Protocol:          model.OpenVPN,
		Port:              41194,
		Tag:               "in-41194-udp",
		Remark:            "🇩🇪 🛡️ OpenVPN (Error-Free)",
		ShareAddrStrategy: "custom",
		ShareAddr:         "vpn.example.com",
		Settings:          string(rawSettings),
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatalf("create OpenVPN inbound: %v", err)
	}

	// Create ClientRecord + ClientInbound + ClientTraffic rows matching panel behavior
	for _, c := range settings.Clients {
		rec := &model.ClientRecord{Email: c.Email, SubID: c.SubID, Enable: c.Enable, TotalGB: c.TotalGB, ExpiryTime: c.ExpiryTime}
		if err := db.Create(rec).Error; err != nil {
			t.Fatalf("create ClientRecord %s: %v", c.Email, err)
		}
		if err := db.Create(&model.ClientInbound{ClientId: rec.Id, InboundId: ib.Id}).Error; err != nil {
			t.Fatalf("create ClientInbound %s: %v", c.Email, err)
		}
		tr := &xray.ClientTraffic{InboundId: ib.Id, Enable: c.Enable, Email: c.Email, Total: c.TotalGB, ExpiryTime: c.ExpiryTime}
		if c.Email == "depleted-user" {
			tr.Up = 600
			tr.Down = 500
		}
		if err := db.Create(tr).Error; err != nil {
			t.Fatalf("create ClientTraffic %s: %v", c.Email, err)
		}
	}

	// Verify Xray subscription paths (raw, json, clash) do NOT emit OpenVPN entries
	subSvc := NewSubService("")
	subs, _, _, _, err := subSvc.GetSubs("subovpn01", "sub.example.com")
	if err != nil {
		t.Fatalf("GetSubs: %v", err)
	}
	if len(subs) != 0 {
		t.Fatalf("expected 0 Xray sub links for OpenVPN-only subId, got %v", subs)
	}
	jsonSvc := NewSubJsonService("", "", "", "", subSvc)
	jsonOut, _, err := jsonSvc.GetJson("subovpn01", "sub.example.com", false)
	if err != nil {
		t.Fatalf("GetJson: %v", err)
	}
	if strings.Contains(jsonOut, "openvpn") || strings.Contains(jsonOut, "41194") {
		t.Fatalf("GetJson leaked OpenVPN: %s", jsonOut)
	}
	clashSvc := NewSubClashService(false, "", false, subSvc)
	clashOut, _, err := clashSvc.GetClash("subovpn01", "sub.example.com")
	if err != nil {
		t.Fatalf("GetClash: %v", err)
	}
	if strings.Contains(clashOut, "openvpn") || strings.Contains(clashOut, "41194") {
		t.Fatalf("GetClash leaked OpenVPN: %s", clashOut)
	}

	// Test HTTP endpoints via Gin router
	gin.SetMode(gin.TestMode)
	router := gin.New()
	NewSUBController(router.Group("/"))

	// Active profile -> 200 + headers + inline .ovpn
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sub/ovpn/subovpn01.ovpn", nil)
	req.Host = "sub.example.com"
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET active .ovpn status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/x-openvpn-profile") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); cd != `attachment; filename="node-01-ovpn-main.ovpn"` {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	body := w.Body.String()
	for _, want := range []string{"# 🇩🇪 🛡️ OpenVPN (Error-Free) - node-01-ovpn-main", "remote vpn.example.com 41194", "<ca>", "<cert>", "<key>", "<tls-crypt>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("profile missing %q", want)
		}
	}

	// Emoji email -> ASCII-safe .ovpn filename in Content-Disposition, UTF-8 preserved in body
	emojiRec := httptest.NewRecorder()
	emojiReq := httptest.NewRequest(http.MethodGet, "/sub/ovpn/subovpn05.ovpn", nil)
	emojiReq.Host = "sub.example.com"
	router.ServeHTTP(emojiRec, emojiReq)
	if emojiRec.Code != http.StatusOK {
		t.Fatalf("GET emoji .ovpn status = %d, want 200", emojiRec.Code)
	}
	if cd := emojiRec.Header().Get("Content-Disposition"); cd != `attachment; filename="vpn-emoji.ovpn"` {
		t.Fatalf("emoji Content-Disposition = %q", cd)
	}

	// Disabled / expired / depleted -> 403, unknown -> 404
	for _, tc := range []struct {
		token string
		code  int
	}{
		{"subovpn02", http.StatusForbidden},
		{"subovpn03", http.StatusForbidden},
		{"subovpn04", http.StatusForbidden},
		{"nonexistent", http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/sub/ovpn/"+tc.token+".ovpn", nil)
		router.ServeHTTP(rec, r)
		if rec.Code != tc.code {
			t.Fatalf("GET /sub/ovpn/%s.ovpn status = %d, want %d", tc.token, rec.Code, tc.code)
		}
	}

	// HTML info JSON includes openvpnProfiles with flag+emoji remark
	infoRec := httptest.NewRecorder()
	infoReq := httptest.NewRequest(http.MethodGet, "/sub/subovpn01?format=info", nil)
	infoReq.Host = "sub.example.com"
	router.ServeHTTP(infoRec, infoReq)
	if infoRec.Code != http.StatusOK {
		t.Fatalf("GET ?format=info status = %d, want 200", infoRec.Code)
	}
	infoBody := infoRec.Body.String()
	if !strings.Contains(infoBody, "subovpn01.ovpn") || !strings.Contains(infoBody, "🇩🇪 🛡️ OpenVPN (Error-Free)") {
		t.Fatalf("expected openvpnProfiles with emoji remark in info JSON, got: %s", infoBody)
	}
}

func TestOpenVPNIPv6UDPAndTCPSubscriptionDownload(t *testing.T) {
	initSubOpenVPNTestDB(t)
	db := database.GetDB()

	createOvpnInbound := func(tag, remark, proto string, port int, subnet, subnet6, email, subID string) {
		settings := openvpn.InboundSettings{
			Proto:       proto,
			Subnet:      subnet,
			SubnetIPv6:  subnet6,
			DNS:         []string{"1.1.1.1", "8.8.8.8"},
			DNS6:        []string{"2606:4700:4700::1111", "2001:4860:4860::8888"},
			TLSMode:     openvpn.DefaultTLSMode,
			DataCiphers: openvpn.DefaultDataCiphers,
			Clients:     []openvpn.ClientSettings{{Email: email, Enable: true, SubID: subID}},
		}
		if _, err := openvpn.EnsureInboundPKI(&settings, tag); err != nil {
			t.Fatalf("EnsureInboundPKI(%s): %v", tag, err)
		}
		rawSettings, err := json.Marshal(settings)
		if err != nil {
			t.Fatalf("Marshal(%s): %v", tag, err)
		}
		ib := &model.Inbound{
			UserId:            1,
			Enable:            true,
			Protocol:          model.OpenVPN,
			Listen:            "2001:db8::10",
			Port:              port,
			Tag:               tag,
			Remark:            remark,
			ShareAddrStrategy: "custom",
			ShareAddr:         "2001:db8::10",
			Settings:          string(rawSettings),
		}
		if err := db.Create(ib).Error; err != nil {
			t.Fatalf("create %s: %v", tag, err)
		}
	}

	createOvpnInbound("OPENVPN-UDP-IPV6", "🇩🇪 🛡️ OpenVPN [IPv6 UDP]", openvpn.ProtoUDP6, 21194, "10.8.11.0/24", "fd00:10:8:11::/64", "starter-openvpn-udp-v6", "subovpnv6udp")
	createOvpnInbound("OPENVPN-TCP-IPV6", "🇩🇪 🛡️ OpenVPN [IPv6 TCP]", openvpn.ProtoTCP6Server, 21195, "10.8.12.0/24", "fd00:10:8:12::/64", "starter-openvpn-tcp-v6", "subovpnv6tcp")

	gin.SetMode(gin.TestMode)
	router := gin.New()
	NewSUBController(router.Group("/"))

	for _, tc := range []struct {
		token     string
		wantProto string
		wantRem   string
	}{
		{"subovpnv6udp", "proto udp6", "remote 2001:db8::10 21194"},
		{"subovpnv6tcp", "proto tcp6-client", "remote 2001:db8::10 21195"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/sub/ovpn/"+tc.token+".ovpn", nil)
		req.Host = "sub.example.com"
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /sub/ovpn/%s.ovpn status = %d, want 200", tc.token, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, tc.wantProto) || !strings.Contains(body, tc.wantRem) {
			t.Fatalf("profile %s missing %q or %q:\n%s", tc.token, tc.wantProto, tc.wantRem, body)
		}
	}
}
