package sub

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestCascadeTrustTunnelSubscriptionRequiresActiveSubID(t *testing.T) {
	initSubOpenVPNTestDB(t)
	db := database.GetDB()

	// Seed an active VLESS inbound with one enabled client and one disabled client.
	vlessSettings, _ := json.Marshal(map[string]any{
		"clients": []map[string]any{
			{
				"id":         "11111111-2222-3333-4444-555555555555",
				"email":      "alice@example.com",
				"enable":     true,
				"subId":      "subactive01",
				"totalGB":    0,
				"expiryTime": 0,
			},
			{
				"id":         "66666666-7777-8888-9999-aaaaaaaaaaaa",
				"email":      "bob@example.com",
				"enable":     false,
				"subId":      "subdisabled01",
				"totalGB":    0,
				"expiryTime": 0,
			},
		},
	})
	ib := &model.Inbound{
		UserId:   1,
		Enable:   true,
		Protocol: model.VLESS,
		Port:     9443,
		Tag:      "P3-VISION",
		Settings: string(vlessSettings),
	}
	if err := db.Create(ib).Error; err != nil {
		t.Fatalf("create vless inbound: %v", err)
	}

	payload, _ := json.Marshal(cascadeTrustTunnelPayload{
		Enabled: true,
		Profiles: []cascadeTrustTunnelProfile{
			{
				Tag:      "TT-MUX443-H2",
				Remark:   "RU->DE TT-MUX443-H2",
				Email:    "starter-tt-mux443",
				DeepLink: "tt://?AAEC",
				TOML:     "vpn_mode = \"general\"\n[endpoint]\naddresses = [\"ru.example.com:443\"]\n",
			},
		},
	})
	if err := db.Create(&model.Setting{
		Key:   cascadeTrustTunnelProfilesKey,
		Value: string(payload),
	}).Error; err != nil {
		t.Fatalf("create cascade setting: %v", err)
	}

	svc := NewSubService("")

	// 1. Active subId receives rewritten cascade TrustTunnel profiles.
	items, _, _, err := svc.GetTrustTunnelProfiles("subactive01", "https", "sub-ru.example.com", "/sub-test/")
	if err != nil || len(items) != 1 {
		t.Fatalf("expected 1 cascade profile for active subId, got len=%d err=%v", len(items), err)
	}
	if items[0].Token != "subactive01-cascade-1" {
		t.Fatalf("unexpected token: %q", items[0].Token)
	}
	if !strings.HasSuffix(items[0].DownloadURL, "/sub-test/trusttunnel/subactive01-cascade-1.toml") {
		t.Fatalf("unexpected downloadUrl: %q", items[0].DownloadURL)
	}

	email, tomlStr, status, err := svc.ResolveTrustTunnelProfile("subactive01-cascade-1", "sub-ru.example.com")
	if err != nil || status != http.StatusOK || email != "starter-tt-mux443" {
		t.Fatalf("resolve active cascade profile failed: email=%q status=%d err=%v", email, status, err)
	}
	if !strings.Contains(tomlStr, `addresses = ["ru.example.com:443"]`) {
		t.Fatalf("unexpected cascade TOML:\n%s", tomlStr)
	}

	// 2. Unknown subId gets empty list and 404 (prevents unauthenticated enumeration).
	unknownItems, _, _, err := svc.GetTrustTunnelProfiles("unknown999", "https", "sub-ru.example.com", "/sub-test/")
	if err != nil || len(unknownItems) != 0 {
		t.Fatalf("expected 0 items for unknown subId, got len=%d err=%v", len(unknownItems), err)
	}
	_, _, stUnknown, _ := svc.ResolveTrustTunnelProfile("unknown999-cascade-1", "sub-ru.example.com")
	if stUnknown != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown subId, got %d", stUnknown)
	}

	// 3. Disabled client subId gets 403.
	_, _, stDisabled, _ := svc.ResolveTrustTunnelProfile("subdisabled01-cascade-1", "sub-ru.example.com")
	if stDisabled != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled subId, got %d", stDisabled)
	}
}
