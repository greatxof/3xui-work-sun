package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeCascadeRunner struct {
	fn func(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, error)
}

func (f fakeCascadeRunner) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, error) {
	return f.fn(ctx, stdin, args...)
}

const sampleBundleJSON = `{
  "schemaVersion": "cascade-bundle-v1",
  "generatedAt": "2026-12-16T00:00:00Z",
  "exitNode": {
    "domain": "de.example.com",
    "ipv4": "203.0.113.20"
  },
  "xrayTrunks": [
    {
      "id": "xhttp-primary",
      "kind": "vless-reality-xhttp",
      "port": 443,
      "uuid": "11111111-2222-3333-4444-555555555555",
      "serverName": "de.example.com",
      "publicKey": "pub-key-test",
      "shortId": "abcd1234"
    }
  ],
  "trustTunnelSuite": []
}`

func TestValidateCascadeBundleJSON(t *testing.T) {
	if err := ValidateCascadeBundleJSON([]byte(sampleBundleJSON)); err != nil {
		t.Fatalf("expected valid bundle, got %v", err)
	}
	if err := ValidateCascadeBundleJSON([]byte(`{"schemaVersion":"wrong"}`)); !errors.Is(err, ErrCascadeInvalidInput) {
		t.Fatalf("expected ErrCascadeInvalidInput for wrong schema, got %v", err)
	}
	oversized := make([]byte, CascadeMaxBundleBytes+1)
	for i := range oversized {
		oversized[i] = ' '
	}
	if err := ValidateCascadeBundleJSON(oversized); !errors.Is(err, ErrCascadeInvalidInput) {
		t.Fatalf("expected ErrCascadeInvalidInput for oversized bundle, got %v", err)
	}
}

func TestNormalizeCascadeTTPresetAlias(t *testing.T) {
	got, err := NormalizeCascadeTTPreset("all-tunnel")
	if err != nil || got != "full" {
		t.Fatalf("expected all-tunnel -> full, got (%q, %v)", got, err)
	}
	got, err = NormalizeCascadeTTPreset("ru-direct")
	if err != nil || got != "ru-direct" {
		t.Fatalf("expected ru-direct, got (%q, %v)", got, err)
	}
	if _, err := NormalizeCascadeTTPreset("bad-preset"); !errors.Is(err, ErrCascadeInvalidInput) {
		t.Fatalf("expected ErrCascadeInvalidInput, got %v", err)
	}
}

func TestCascadeServiceStatusEnrichesObservatory(t *testing.T) {
	svc := &CascadeService{
		runner: fakeCascadeRunner{
			fn: func(_ context.Context, _ []byte, args ...string) ([]byte, []byte, error) {
				if !slices.Equal(args, []string{"cascade", "status", "--json"}) {
					t.Fatalf("unexpected args: %v", args)
				}
				return []byte(`{
					"enabled": true,
					"mode": "cascade",
					"hasSavedExit": true,
					"ipFamily": "ipv4",
					"resolvedExitAddress": "203.0.113.20",
					"exitDomain": "de.example.com",
					"failClosed": true,
					"ttPreset": "ru-direct",
					"xrayTrunks": [
						{"id": "xhttp-primary", "kind": "vless-reality-xhttp", "port": 443, "serverName": "de.example.com"},
						{"id": "vision-fallback", "kind": "vless-reality-vision", "port": 443, "serverName": "de.example.com"}
					],
					"trustTunnelSuite": [],
					"nginxActive": true,
					"nginxStreamSynced": true,
					"nftablesRequired": false,
					"nftablesActive": false,
					"trustTunnelProfileCount": 0,
					"canExportDeBundle": false,
					"ruDirectDomains": ["ru", "gosuslugi.ru"],
					"ruDirectCidrs": ["10.0.0.0/8"]
				}`), nil, nil
			},
		},
		observatoryFn: func() []ObsTagSnapshot {
			return []ObsTagSnapshot{
				{Tag: "de-exit-xhttp", Alive: true, Delay: 42, LastSeenTime: 1700000000},
				{Tag: "de-exit-vision", Alive: false, Delay: 0, LastTryTime: 1700000001},
			}
		},
		xrayRunningFn: func() bool { return true },
	}

	st, err := svc.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	if !st.XrayRunning || len(st.XrayTrunks) != 2 {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.XrayTrunks[0].OutboundTag != "de-exit-xhttp" || st.XrayTrunks[0].Alive == nil || !*st.XrayTrunks[0].Alive || *st.XrayTrunks[0].DelayMs != 42 {
		t.Fatalf("expected xhttp observatory enrichment, got %+v", st.XrayTrunks[0])
	}
	if st.XrayTrunks[1].OutboundTag != "de-exit-vision" || st.XrayTrunks[1].Alive == nil || *st.XrayTrunks[1].Alive {
		t.Fatalf("expected vision observatory enrichment, got %+v", st.XrayTrunks[1])
	}
}

func TestCascadeServiceMultiExitObservatoryAndOperations(t *testing.T) {
	var seenArgs [][]string
	reconcileCount := 0
	svc := &CascadeService{
		runner: fakeCascadeRunner{
			fn: func(_ context.Context, _ []byte, args ...string) ([]byte, []byte, error) {
				seenArgs = append(seenArgs, append([]string(nil), args...))
				switch args[1] {
				case "status":
					return []byte(`{
						"enabled": true,
						"mode": "cascade",
						"hasSavedExit": true,
						"exitCount": 2,
						"maxExits": 8,
						"exits": [
							{
								"exitId": "de119",
								"label": "DE-119",
								"slot": 0,
								"mode": "cascade",
								"ipFamily": "ipv4",
								"exitDomain": "de119.example.com",
								"routingPreset": "ru-direct",
								"xrayTrunks": [
									{"id": "xhttp-primary", "kind": "vless-tls-xhttp", "port": 443, "serverName": "de119.example.com", "outboundTag": "exit-de119-xhttp"},
									{"id": "vision-fallback", "kind": "vless-reality-vision", "port": 443, "serverName": "de119.example.com", "outboundTag": "exit-de119-vision"}
								],
								"cascadeInbounds": []
							},
							{
								"exitId": "eu2",
								"label": "EU-2",
								"slot": 1,
								"mode": "direct",
								"ipFamily": "ipv6",
								"exitDomain": "eu2.example.com",
								"routingPreset": "full",
								"xrayTrunks": [
									{"id": "vision-fallback", "kind": "vless-reality-vision", "port": 443, "serverName": "eu2.example.com", "outboundTag": "exit-eu2-vision"}
								],
								"cascadeInbounds": []
							}
						],
						"xrayTrunks": [],
						"trustTunnelSuite": [],
						"canExportDeBundle": true,
						"exportRequiresEntryConfirm": true,
						"ruDirectDomains": [],
						"ruDirectCidrs": []
					}`), nil, nil
				case "update-exit":
					return []byte(`{"status":"UPDATED","exitId":"de119"}`), nil, nil
				case "mode":
					return []byte(`{"status":"SWITCHED","exitId":"eu2","mode":"cascade"}`), nil, nil
				case "delete":
					return []byte(`{"status":"DELETED","exitId":"eu2"}`), nil, nil
				default:
					return []byte(`{"status":"OK"}`), nil, nil
				}
			},
		},
		observatoryFn: func() []ObsTagSnapshot {
			return []ObsTagSnapshot{
				{Tag: "exit-de119-xhttp", Alive: true, Delay: 19, LastSeenTime: 1700000010},
				{Tag: "exit-de119-vision", Alive: true, Delay: 24, LastSeenTime: 1700000011},
				{Tag: "exit-eu2-vision", Alive: false, Delay: 0, LastTryTime: 1700000012},
			}
		},
		reconcileFn: func(restartXray bool) error {
			if restartXray {
				reconcileCount++
			}
			return nil
		},
		xrayRunningFn: func() bool { return true },
	}

	st, err := svc.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	if len(st.Exits) != 2 || !st.ExportRequiresEntryConfirm {
		t.Fatalf("expected 2 exits and exportRequiresEntryConfirm=true, got %+v", st)
	}
	if st.Exits[0].XrayTrunks[0].Alive == nil || !*st.Exits[0].XrayTrunks[0].Alive || *st.Exits[0].XrayTrunks[0].DelayMs != 19 {
		t.Fatalf("expected exit-de119-xhttp alive=true delay=19, got %+v", st.Exits[0].XrayTrunks[0])
	}
	if st.Exits[0].XrayTrunks[1].Alive == nil || !*st.Exits[0].XrayTrunks[1].Alive || *st.Exits[0].XrayTrunks[1].DelayMs != 24 {
		t.Fatalf("expected exit-de119-vision alive=true delay=24, got %+v", st.Exits[0].XrayTrunks[1])
	}
	if st.Exits[1].XrayTrunks[0].Alive == nil || *st.Exits[1].XrayTrunks[0].Alive {
		t.Fatalf("expected exit-eu2-vision alive=false, got %+v", st.Exits[1].XrayTrunks[0])
	}

	label := "Frankfurt"
	enableHy2 := true
	enableAwg := true
	if _, err := svc.UpdateExit(context.Background(), CascadeUpdateExitOptions{
		ExitID:          "de119",
		Label:           &label,
		IPFamily:        "ipv4",
		RoutingPreset:   "full",
		EnableHysteria2: &enableHy2,
		EnableAmneziaWG: &enableAwg,
	}); err != nil {
		t.Fatalf("UpdateExit failed: %v", err)
	}
	if _, err := svc.SwitchModeForExit(context.Background(), "eu2", "cascade"); err != nil {
		t.Fatalf("SwitchModeForExit failed: %v", err)
	}
	if _, err := svc.DeleteForExit(context.Background(), "eu2"); err != nil {
		t.Fatalf("DeleteForExit failed: %v", err)
	}
	if reconcileCount != 3 {
		t.Fatalf("expected 3 reconciles, got %d", reconcileCount)
	}
	foundUpdateExit := false
	for _, a := range seenArgs {
		joined := strings.Join(a, " ")
		if strings.Contains(joined, "cascade update-exit --exit-id de119") &&
			strings.Contains(joined, "--with-hysteria2") &&
			strings.Contains(joined, "--with-amneziawg") &&
			strings.Contains(joined, "--no-restart") {
			foundUpdateExit = true
		}
	}
	if !foundUpdateExit {
		t.Fatalf("update-exit args not observed: %v", seenArgs)
	}
}

func TestCascadeServiceSetExitUsesStdinAndReconciles(t *testing.T) {
	var seenStdin []byte
	var seenArgs []string
	reconciled := false
	svc := &CascadeService{
		runner: fakeCascadeRunner{
			fn: func(_ context.Context, stdin []byte, args ...string) ([]byte, []byte, error) {
				if len(args) >= 2 && args[1] == "set-exit" {
					seenStdin = append([]byte(nil), stdin...)
					seenArgs = append([]string(nil), args...)
					return []byte(`{"status":"APPLIED","mode":"cascade"}`), nil, nil
				}
				return []byte(`{"enabled":true,"mode":"cascade","xrayTrunks":[],"trustTunnelSuite":[],"ruDirectDomains":[],"ruDirectCidrs":[]}`), nil, nil
			},
		},
		reconcileFn: func(restartXray bool) error {
			reconciled = restartXray
			return nil
		},
		xrayRunningFn: func() bool { return true },
	}

	st, err := svc.SetExit(context.Background(), []byte(sampleBundleJSON), "ipv4", "all-tunnel")
	if err != nil {
		t.Fatalf("SetExit failed: %v", err)
	}
	if !reconciled || !st.Enabled {
		t.Fatalf("expected reconcile and enabled status, got reconciled=%v st=%+v", reconciled, st)
	}
	joinedArgs := strings.Join(seenArgs, " ")
	if strings.Contains(joinedArgs, "11111111-2222-3333-4444-555555555555") {
		t.Fatalf("secret leaked into argv: %s", joinedArgs)
	}
	if !strings.Contains(joinedArgs, "--bundle -") || !strings.Contains(joinedArgs, "--no-restart") || !strings.Contains(joinedArgs, "--tt-preset full") {
		t.Fatalf("unexpected set-exit args: %s", joinedArgs)
	}
	if !strings.Contains(string(seenStdin), "cascade-bundle-v1") {
		t.Fatalf("expected bundle on stdin, got %q", string(seenStdin))
	}
}

func TestCascadeServiceExportDEBundleCleansUpTempFile(t *testing.T) {
	tmpDir := t.TempDir()
	var writtenPath string
	svc := &CascadeService{
		tempDirFn: func() string { return tmpDir },
		runner: fakeCascadeRunner{
			fn: func(_ context.Context, _ []byte, args ...string) ([]byte, []byte, error) {
				for i := range args {
					if args[i] == "--out" && i+1 < len(args) {
						writtenPath = args[i+1]
					}
				}
				if writtenPath == "" {
					t.Fatalf("missing --out argument: %v", args)
				}
				if err := os.WriteFile(writtenPath, []byte(sampleBundleJSON), 0o600); err != nil {
					return nil, nil, err
				}
				return []byte(`{"status":"EXPORTED"}`), nil, nil
			},
		},
	}

	data, err := svc.ExportDEBundle(context.Background())
	if err != nil {
		t.Fatalf("ExportDEBundle failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil || parsed["schemaVersion"] != "cascade-bundle-v1" {
		t.Fatalf("unexpected exported bundle: %s", string(data))
	}
	if _, err := os.Stat(writtenPath); !os.IsNotExist(err) {
		t.Fatalf("expected temp export file %s to be deleted", writtenPath)
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected empty temp dir %s, found %v (err=%v)", filepath.Base(tmpDir), entries, err)
	}
}

func TestCascadeServiceBusyGuard(t *testing.T) {
	cascadeOpMu.Lock()
	defer cascadeOpMu.Unlock()

	svc := &CascadeService{
		runner: fakeCascadeRunner{
			fn: func(_ context.Context, _ []byte, _ ...string) ([]byte, []byte, error) {
				t.Fatal("runner must not be called while busy")
				return nil, nil, nil
			},
		},
	}
	if _, err := svc.SwitchMode(context.Background(), "direct"); !errors.Is(err, ErrCascadeBusy) {
		t.Fatalf("expected ErrCascadeBusy, got %v", err)
	}
}
