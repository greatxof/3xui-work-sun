package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/web/runtime"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// The manual switch applies through the runtime, and the core's API removal
// drops the credential only: whether the live session ends is what the setting
// asks for, exactly as on the auto-disable path #6533 reports from.
func TestManualClientDisableHonoursRestartSetting(t *testing.T) {
	const email = "manual-disable@example.com"

	for _, tc := range []struct {
		name    string
		setting bool
		want    bool
	}{
		{"setting on", true, true},
		{"setting off", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupConflictDB(t)
			setRestartOnClientDisable(t, tc.setting)

			mgr := runtime.NewManager(runtime.LocalDeps{APIPort: func() int { return 0 }})
			mgr.SetLocalRuntimeOverride(&fakeNodeRuntime{})
			runtime.SetManager(mgr)
			t.Cleanup(func() { runtime.SetManager(nil) })

			seedInboundConflict(t, "manual-disable", "0.0.0.0", 50055, model.VLESS, `{"network":"tcp"}`,
				`{"clients":[{"email":"`+email+`","id":"5f2eb9d6-3a2f-4a55-9812-6ea1e2f7a333","enable":true}]}`)
			inbound := loadInboundByTag(t, "manual-disable")

			inboundSvc := InboundService{}
			clientSvc := ClientService{}
			clients, err := inboundSvc.GetClients(inbound)
			if err != nil {
				t.Fatalf("GetClients: %v", err)
			}
			if err := clientSvc.SyncInbound(nil, inbound.Id, clients); err != nil {
				t.Fatalf("SyncInbound: %v", err)
			}
			if err := database.GetDB().Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: email, Enable: true}).Error; err != nil {
				t.Fatalf("seed traffic: %v", err)
			}

			changed, needRestart, err := clientSvc.SetClientEnableByEmail(&inboundSvc, email, false)
			if err != nil {
				t.Fatalf("SetClientEnableByEmail: %v", err)
			}
			if !changed {
				t.Fatal("the disable must be recorded")
			}
			if needRestart != tc.want {
				t.Fatalf("needRestart = %v, want %v", needRestart, tc.want)
			}
		})
	}
}

// Every way a client leaves a running local inbound asks for the same restart: the tick
// honours the request itself, so no path may rely on a later config diff to notice.
func TestClientLeavingARunningInboundQueuesTheSessionDrop(t *testing.T) {
	const email = "leaving@example.com"
	const vlessClient = `{"email":"` + email + `","id":"5f2eb9d6-3a2f-4a55-9812-6ea1e2f7a555","enable":true}`
	const wireguardClient = `{"email":"` + email + `","publicKey":"cHVibGljLWtleS1mb3ItdGhlLXRlc3QtcGVlci0wMDAwMDA=","allowedIPs":["10.9.0.2/32"],"enable":true}`

	for _, tc := range []struct {
		name     string
		protocol model.Protocol
		settings string
		setting  bool
		leave    func(*testing.T, *InboundService, *ClientService, *model.Inbound) error
		want     bool
	}{
		{
			"delete", model.VLESS, `{"clients":[` + vlessClient + `]}`, true,
			func(_ *testing.T, inboundSvc *InboundService, clientSvc *ClientService, ib *model.Inbound) error {
				_, err := clientSvc.DelInboundClientByEmail(inboundSvc, ib.Id, email, false, true)
				return err
			}, true,
		},
		{
			"bulk disable", model.VLESS, `{"clients":[` + vlessClient + `]}`, true,
			func(_ *testing.T, inboundSvc *InboundService, clientSvc *ClientService, _ *model.Inbound) error {
				_, _, err := clientSvc.BulkSetEnable(inboundSvc, []string{email}, false)
				return err
			}, true,
		},
		{
			"detach", model.VLESS, `{"clients":[` + vlessClient + `]}`, true,
			func(_ *testing.T, inboundSvc *InboundService, clientSvc *ClientService, ib *model.Inbound) error {
				_, err := clientSvc.DetachByEmail(inboundSvc, ib.Id, email)
				return err
			}, true,
		},
		{
			"bulk delete", model.VLESS, `{"clients":[` + vlessClient + `]}`, true,
			func(_ *testing.T, inboundSvc *InboundService, clientSvc *ClientService, _ *model.Inbound) error {
				_, _, err := clientSvc.BulkDelete(inboundSvc, []string{email}, false)
				return err
			}, true,
		},
		{
			"setting off", model.VLESS, `{"clients":[` + vlessClient + `]}`, false,
			func(_ *testing.T, inboundSvc *InboundService, clientSvc *ClientService, _ *model.Inbound) error {
				_, _, err := clientSvc.SetClientEnableByEmail(inboundSvc, email, false)
				return err
			}, false,
		},
		// A WireGuard session ends with its peer: there is nothing left to restart for.
		{
			"wireguard peer", model.WireGuard, `{"secretKey":"server","clients":[` + wireguardClient + `]}`, true,
			func(_ *testing.T, inboundSvc *InboundService, clientSvc *ClientService, _ *model.Inbound) error {
				_, _, err := clientSvc.SetClientEnableByEmail(inboundSvc, email, false)
				return err
			}, false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupConflictDB(t)
			setRestartOnClientDisable(t, tc.setting)
			wasQueued := pendingXraySessionDrop.Swap(false)
			t.Cleanup(func() { pendingXraySessionDrop.Store(wasQueued) })
			mgr := runtime.NewManager(runtime.LocalDeps{APIPort: func() int { return 0 }})
			mgr.SetLocalRuntimeOverride(&fakeNodeRuntime{})
			runtime.SetManager(mgr)
			t.Cleanup(func() { runtime.SetManager(nil) })

			seedInboundConflict(t, "leaving", "127.0.0.1", 50056, tc.protocol, `{"network":"tcp"}`, tc.settings)
			inbound := loadInboundByTag(t, "leaving")
			inboundSvc, clientSvc := InboundService{}, ClientService{}
			clients, err := inboundSvc.GetClients(inbound)
			if err != nil {
				t.Fatalf("GetClients: %v", err)
			}
			if err := clientSvc.SyncInbound(nil, inbound.Id, clients); err != nil {
				t.Fatalf("SyncInbound: %v", err)
			}
			if err := database.GetDB().Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: email, Enable: true}).Error; err != nil {
				t.Fatalf("seed traffic: %v", err)
			}

			if err := tc.leave(t, &inboundSvc, &clientSvc, inbound); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if got := pendingXraySessionDrop.Load(); got != tc.want {
				t.Fatalf("session drop queued = %v, want %v", got, tc.want)
			}
		})
	}
}
