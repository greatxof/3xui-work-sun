package service

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/amneziawgnet"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wireguard"
	"github.com/mhsanaei/3x-ui/v3/internal/web/runtime"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func awgIsolationRelay(t *testing.T, id int, emails ...string) xray.InboundConfig {
	t.Helper()
	accs := make([]relayAccount, 0, len(emails))
	for _, e := range emails {
		accs = append(accs, relayAccount{User: e, Pass: amneziawgnet.SocksPassword()})
	}
	return xray.InboundConfig{
		Tag: fmt.Sprintf("awg-%d", id), Protocol: "socks", Listen: mustJSON(t, "127.0.0.1"),
		Port: amneziawgnet.SOCKSPortForInbound(id), AmneziaWGInboundID: id, AmneziaWGRelay: true,
		Settings: mustJSON(t, map[string]any{
			"auth": "password", "udp": true,
			"accounts": accs,
		}),
	}
}

func TestAmneziaWGClientChurnHotAppliesWithoutCoreRestart(t *testing.T) {
	setupBulkDB(t)
	if err := (&SettingService{}).SetRestartXrayOnClientDisable(true); err != nil {
		t.Fatal(err)
	}

	_, srvPub, _ := wireguard.GenerateWireguardKeypair()
	_, peer1Pub, _ := wireguard.GenerateWireguardKeypair()
	_, peer2Pub, _ := wireguard.GenerateWireguardKeypair()
	_, peer2PubRot, _ := wireguard.GenerateWireguardKeypair()

	srvPriv, srvPubReal, _ := wireguard.GenerateWireguardKeypair()
	_ = srvPub
	clients := []model.Client{
		{Email: "alpha@test", PublicKey: peer1Pub, AllowedIPs: []string{"10.88.32.2/32"}, Enable: true},
	}
	settingsBytes, _ := json.Marshal(map[string]any{
		"server": map[string]any{
			"privateKey":          srvPriv,
			"publicKey":           srvPubReal,
			"subnetIp":            "10.88.32.0",
			"subnetCidr":          24,
			"mtu":                 1420,
			"jc":                  4,
			"jmin":                40,
			"jmax":                70,
			"s1":                  20,
			"s2":                  30,
			"s3":                  20,
			"s4":                  20,
			"headerProtectionKey": srvPubReal,
		},
		"clients": clients,
	})
	ib := &model.Inbound{
		Tag: "AMNEZIAWG-3.1", Enable: true, Port: 29177, Listen: "0.0.0.0",
		Protocol: model.AmneziaWG, Settings: string(settingsBytes),
	}
	// Seed via Direct DB helper from test suite
	seedInboundConflict(t, ib.Tag, ib.Listen, ib.Port, ib.Protocol, "{}", ib.Settings)
	savedIb := loadInboundByTag(t, ib.Tag)

	svc := &XrayService{}
	relay1 := awgIsolationRelay(t, savedIb.Id, "alpha@test")
	ordinary := isolationRelay(t, 960280, "ordinary@test")
	ordinary.TuicRelay = false
	ordinary.TuicInboundID = 0
	ordinary.Port = freeLoopbackPort(t)
	ordinary.Settings = mustJSON(t, map[string]any{"auth": "noauth", "udp": true})

	before := (balancerTestConfig{outbounds: allBalancerTestOutbounds}).build(t, freeLoopbackPort(t))
	before.InboundConfigs = append(before.InboundConfigs, ordinary, relay1)
	_ = startIsolationCore(t, before)
	if err := publishAwgRelayReadiness(before); err != nil {
		t.Fatalf("publishAwgRelayReadiness: %v", err)
	}

	process := xray.NewTestProcess(before, filepath.Join(t.TempDir(), "config.json"))

	// 1. Add peer including non-ASCII UTF-8 username: must hot-apply!
	relayAdded := awgIsolationRelay(t, savedIb.Id, "alpha@test", "новый@test")
	afterAdd := *before
	afterAdd.InboundConfigs = []xray.InboundConfig{before.InboundConfigs[0], ordinary, relayAdded}
	applied, err := svc.tryHotApply(process, &afterAdd)
	if !applied || err != nil {
		t.Fatalf("tryHotApply(AWG add) = (%v, %v), want (true, nil)", applied, err)
	}
	if err := verifyAwgRelay(nil, &relayAdded); err != nil {
		t.Fatalf("verifyAwgRelay after UTF-8 add failed: %v", err)
	}

	// 2. Delete / disable peer even with RestartXrayOnClientDisable=true: must hot-apply without restart!
	_ = peer2Pub
	_ = peer2PubRot
	afterDel := *before
	afterDel.InboundConfigs = []xray.InboundConfig{before.InboundConfigs[0], ordinary, relay1}
	applied, err = svc.tryHotApply(process, &afterDel)
	if !applied || err != nil {
		t.Fatalf("tryHotApply(AWG remove) = (%v, %v), want (true, nil)", applied, err)
	}
	if err := verifyAwgRelay(&relayAdded, &relay1); err != nil {
		t.Fatalf("removed account check failed: %v", err)
	}
}

func TestLocalAmneziaWGCRUDRequestsReconcileNotRestart(t *testing.T) {
	wasRestart := isNeedXrayRestart.Swap(false)
	wasReconcile := isNeedXrayReconcile.Swap(false)
	t.Cleanup(func() {
		amneziawgnet.GetManager().Remove(941111)
		isNeedXrayRestart.Store(wasRestart)
		isNeedXrayReconcile.Store(wasReconcile)
	})
	svc := &XrayService{}
	rt := runtime.NewLocal(runtime.LocalDeps{
		APIPort:          func() int { return 0 },
		SetNeedRestart:   svc.SetToNeedRestart,
		RequestReconcile: svc.SetToNeedReconcile,
	})
	_, srvPriv := "", ""
	srvPriv, srvPub, _ := wireguard.GenerateWireguardKeypair()
	_, peerPub, _ := wireguard.GenerateWireguardKeypair()
	settings, _ := json.Marshal(map[string]any{
		"server": map[string]any{
			"privateKey": srvPriv, "publicKey": srvPub, "subnetIp": "10.221.0.0", "subnetCidr": 24,
			"mtu": 1420, "jc": 4, "jmin": 40, "jmax": 70, "s1": 20, "s2": 30, "s3": 20, "s4": 20,
		},
		"clients": []map[string]any{
			{"email": "p1@test", "enable": true, "publicKey": peerPub, "allowedIPs": []string{"10.221.0.2/32"}},
		},
	})
	ib := &model.Inbound{Id: 941111, Tag: "awg-no-restart", Port: 58961, Protocol: model.AmneziaWG, Enable: true, Settings: string(settings)}
	if err := rt.UpdateInbound(context.Background(), ib, ib); err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}
	if isNeedXrayRestart.Load() || !isNeedXrayReconcile.Load() {
		t.Fatalf("expected restart=false, reconcile=true; got restart=%t reconcile=%t", isNeedXrayRestart.Load(), isNeedXrayReconcile.Load())
	}
}

func TestSetToNeedReconcileTriggersWakeupAndDeferredRetryDoesNotSpin(t *testing.T) {
	wasReconcile := isNeedXrayReconcile.Swap(false)
	t.Cleanup(func() {
		SetReconcileWakeup(nil)
		isNeedXrayReconcile.Store(wasReconcile)
	})

	wakeCount := 0
	SetReconcileWakeup(func() {
		wakeCount++
	})

	svc := &XrayService{}
	svc.markNeedReconcileDeferred()
	if !isNeedXrayReconcile.Load() || wakeCount != 0 {
		t.Fatalf("deferred retry should mark flag without firing wakeup: flag=%t wakeCount=%d", isNeedXrayReconcile.Load(), wakeCount)
	}

	isNeedXrayReconcile.Store(false)
	svc.SetToNeedReconcile()
	if !isNeedXrayReconcile.Load() || wakeCount != 1 {
		t.Fatalf("SetToNeedReconcile should set flag and fire wakeup once: flag=%t wakeCount=%d", isNeedXrayReconcile.Load(), wakeCount)
	}

	SetReconcileWakeup(nil)
	isNeedXrayReconcile.Store(false)
	svc.SetToNeedReconcile()
	if !isNeedXrayReconcile.Load() || wakeCount != 1 {
		t.Fatalf("cleared wakeup should not fire: flag=%t wakeCount=%d", isNeedXrayReconcile.Load(), wakeCount)
	}
}
