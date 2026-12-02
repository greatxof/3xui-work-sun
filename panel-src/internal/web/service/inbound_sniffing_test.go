package service

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func setupInboundSniffingTestDB(t *testing.T) {
	t.Helper()
	dbDir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dbDir)
	dbtest.InitDB(t, filepath.Join(dbDir, "x-ui.db"))
	// Ensure a default admin user exists for AddInbound foreign key/userId checks if needed.
	_ = database.GetDB()
}

func TestAddInboundDefaultSniffingAndWireGuardUpdatePreservation(t *testing.T) {
	setupInboundSniffingTestDB(t)
	s := &InboundService{}

	protocols := []struct {
		proto    model.Protocol
		port     int
		settings string
		stream   string
	}{
		{model.VLESS, 10001, `{"clients":[],"decryption":"none"}`, `{"network":"tcp","security":"none"}`},
		{model.VMESS, 10002, `{"clients":[]}`, `{"network":"tcp","security":"none"}`},
		{model.Trojan, 10003, `{"clients":[]}`, `{"network":"tcp","security":"none"}`},
		{model.Shadowsocks, 10004, `{"method":"chacha20-ietf-poly1305","password":"pass","network":"tcp,udp","clients":[]}`, `{"network":"tcp","security":"none"}`},
		{model.Hysteria, 10005, `{"version":2,"clients":[]}`, `{"network":"hysteria","security":"none"}`},
		{model.WireGuard, 51821, `{"secretKey":"` + testWGKeyB64(t) + `","peers":[],"mtu":1420,"noKernelTun":true}`, `{}`},
	}

	var wgInbound *model.Inbound
	for _, tc := range protocols {
		ib := &model.Inbound{
			UserId:         1,
			Enable:         true,
			Remark:         "test-" + string(tc.proto),
			Port:           tc.port,
			Protocol:       tc.proto,
			Settings:       tc.settings,
			StreamSettings: tc.stream,
			Sniffing:       "",
		}
		added, _, err := s.AddInbound(ib)
		if err != nil {
			t.Fatalf("AddInbound(%s) failed: %v", tc.proto, err)
		}
		var parsed struct {
			Enabled      bool     `json:"enabled"`
			DestOverride []string `json:"destOverride"`
			MetadataOnly bool     `json:"metadataOnly"`
			RouteOnly    bool     `json:"routeOnly"`
		}
		if err := json.Unmarshal([]byte(added.Sniffing), &parsed); err != nil {
			t.Fatalf("unmarshal sniffing for %s (%q): %v", tc.proto, added.Sniffing, err)
		}
		if !parsed.Enabled || parsed.MetadataOnly || !parsed.RouteOnly {
			t.Fatalf("unexpected default sniffing flags for %s: %+v", tc.proto, parsed)
		}
		if want := []string{"http", "tls", "quic"}; !slices.Equal(parsed.DestOverride, want) {
			t.Fatalf("destOverride for %s = %v, want %v", tc.proto, parsed.DestOverride, want)
		}
		if tc.proto == model.WireGuard {
			wgInbound = added
		}
	}

	// Explicit disabled sniffing must not be overridden on AddInbound.
	explicitDisabled := &model.Inbound{
		UserId:         1,
		Enable:         true,
		Remark:         "explicit-off",
		Port:           10009,
		Protocol:       model.VLESS,
		Settings:       `{"clients":[],"decryption":"none"}`,
		StreamSettings: `{"network":"tcp","security":"none"}`,
		Sniffing:       `{"enabled":false}`,
	}
	addedOff, _, err := s.AddInbound(explicitDisabled)
	if err != nil {
		t.Fatalf("AddInbound explicit off failed: %v", err)
	}
	if addedOff.Sniffing != `{"enabled":false}` {
		t.Fatalf("explicit disabled sniffing was overwritten: %q", addedOff.Sniffing)
	}

	// Editing WireGuard inbound without sniffing (or with sniffing enabled) preserves sniffing.enabled = true.
	wgEditOmitted := *wgInbound
	wgEditOmitted.Remark = "updated-wg-remark"
	wgEditOmitted.Sniffing = ""
	updated, _, err := s.UpdateInbound(&wgEditOmitted)
	if err != nil {
		t.Fatalf("UpdateInbound(wireguard) failed: %v", err)
	}
	var updatedSniffing struct {
		Enabled   bool `json:"enabled"`
		RouteOnly bool `json:"routeOnly"`
	}
	if err := json.Unmarshal([]byte(updated.Sniffing), &updatedSniffing); err != nil {
		t.Fatalf("unmarshal updated wireguard sniffing: %v", err)
	}
	if !updatedSniffing.Enabled || !updatedSniffing.RouteOnly {
		t.Fatalf("wireguard sniffing reset after edit: %q", updated.Sniffing)
	}
}
