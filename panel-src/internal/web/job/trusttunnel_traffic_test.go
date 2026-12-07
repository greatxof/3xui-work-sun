package job

import (
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestTrustTunnelTrafficIsolationAndLiveSpeedBucket(t *testing.T) {
	setupIntegrationDB(t)
	db := database.GetDB()

	ovpnInbound := &model.Inbound{
		UserId:   1,
		Tag:      "ovpn-41194-udp",
		Enable:   true,
		Port:     41194,
		Protocol: model.OpenVPN,
		Settings: `{"clients":[{"email":"starter","enable":true}]}`,
	}
	if err := db.Create(ovpnInbound).Error; err != nil {
		t.Fatalf("create openvpn inbound: %v", err)
	}

	ttInbound := &model.Inbound{
		UserId:   1,
		Tag:      "tt-28443",
		Enable:   true,
		Port:     28443,
		Protocol: model.TrustTunnel,
		Settings: `{"clients":[{"email":"starter","username":"starter","password":"pw","enable":true}]}`,
	}
	if err := db.Create(ttInbound).Error; err != nil {
		t.Fatalf("create trusttunnel inbound: %v", err)
	}

	if err := db.Create(&xray.ClientTraffic{
		InboundId: ovpnInbound.Id,
		Email:     "starter",
		Enable:    true,
	}).Error; err != nil {
		t.Fatalf("create shared client traffic: %v", err)
	}

	ttJob := NewTrustTunnelJob()
	t0 := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	payload, ok := ttJob.processCollectedTraffic(
		nil,
		[]trusttunnel.InboundTrafficDelta{{InboundID: ttInbound.Id, Tag: ttInbound.Tag, Up: 1500, Down: 3500}},
		[]trusttunnel.ClientTrafficDelta{{InboundID: ttInbound.Id, Email: "starter", Up: 1500, Down: 3500}},
		[]string{"starter"},
		[]string{ttInbound.Tag},
		t0,
	)
	if !ok {
		t.Fatal("expected TrustTunnel traffic processing to persist")
	}

	var gotOVPN, gotTT model.Inbound
	if err := db.First(&gotOVPN, ovpnInbound.Id).Error; err != nil {
		t.Fatalf("reload ovpn inbound: %v", err)
	}
	if err := db.First(&gotTT, ttInbound.Id).Error; err != nil {
		t.Fatalf("reload tt inbound: %v", err)
	}
	if gotTT.Up != 1500 || gotTT.Down != 3500 {
		t.Fatalf("trusttunnel inbound traffic = (%d, %d), want (1500, 3500)", gotTT.Up, gotTT.Down)
	}
	if gotOVPN.Up != 0 || gotOVPN.Down != 0 {
		t.Fatalf("openvpn inbound must not receive trusttunnel traffic: got (%d, %d)", gotOVPN.Up, gotOVPN.Down)
	}
	if payload["trafficSource"] != "trusttunnel" || payload["clientTrafficSource"] != "trusttunnel" {
		t.Fatalf("unexpected trusttunnel speed sources: %+v", payload)
	}
	if payload["trafficIntervalMs"] != int64(10000) || payload["clientTrafficIntervalMs"] != int64(10000) {
		t.Fatalf("unexpected trusttunnel speed intervals: %+v", payload)
	}
}
