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
