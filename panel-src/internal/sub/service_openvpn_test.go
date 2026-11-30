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
			{Email: "de126-ovpn-main", Enable: true, SubID: "subovpn01"},
			{Email: "disabled-user", Enable: false, SubID: "subovpn02"},
			{Email: "expired-user", Enable: true, SubID: "subovpn03", ExpiryTime: time.Now().Add(-time.Hour).UnixMilli()},
			{Email: "depleted-user", Enable: true, SubID: "subovpn04", TotalGB: 1000},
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
		Remark:            "DE-de126 | OpenVPN (Error-Free)",
		ShareAddrStrategy: "custom",
		ShareAddr:         "de126.alexsun55.ru",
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
	subs, _, _, _, err := subSvc.GetSubs("subovpn01", "de126-sub.alexsun55.ru")
	if err != nil {
		t.Fatalf("GetSubs: %v", err)
	}
	if len(subs) != 0 {
		t.Fatalf("expected 0 Xray sub links for OpenVPN-only subId, got %v", subs)
	}
	jsonSvc := NewSubJsonService("", "", "", "", subSvc)
	jsonOut, _, err := jsonSvc.GetJson("subovpn01", "de126-sub.alexsun55.ru", false)
	if err != nil {
		t.Fatalf("GetJson: %v", err)
	}
	if strings.Contains(jsonOut, "openvpn") || strings.Contains(jsonOut, "41194") {
		t.Fatalf("GetJson leaked OpenVPN: %s", jsonOut)
	}
	clashSvc := NewSubClashService(false, "", false, subSvc)
	clashOut, _, err := clashSvc.GetClash("subovpn01", "de126-sub.alexsun55.ru")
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
	req.Host = "de126-sub.alexsun55.ru"
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET active .ovpn status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/x-openvpn-profile") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); cd != `attachment; filename="de126-ovpn-main.ovpn"` {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	body := w.Body.String()
	for _, want := range []string{"remote de126.alexsun55.ru 41194", "<ca>", "<cert>", "<key>", "<tls-crypt>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("profile missing %q", want)
		}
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

	// HTML info JSON includes openvpnProfiles even when Xray links are empty
	infoRec := httptest.NewRecorder()
	infoReq := httptest.NewRequest(http.MethodGet, "/sub/subovpn01?format=info", nil)
	infoReq.Host = "de126-sub.alexsun55.ru"
	router.ServeHTTP(infoRec, infoReq)
	if infoRec.Code != http.StatusOK {
		t.Fatalf("GET ?format=info status = %d, want 200", infoRec.Code)
	}
	if !strings.Contains(infoRec.Body.String(), "subovpn01.ovpn") {
		t.Fatalf("expected openvpnProfiles in info JSON, got: %s", infoRec.Body.String())
	}
}
