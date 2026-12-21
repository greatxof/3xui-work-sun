package trusttunnel

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupInboundNetworkAdditiveNftAndUfw(t *testing.T) {
	var calls []string
	run := func(name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		calls = append(calls, cmd)
		if name == "ufw" && len(args) >= 1 && args[0] == "status" {
			return "Status: active\n", nil
		}
		return "", nil
	}
	lookPath := func(file string) (string, error) {
		if file == "nft" || file == "ufw" {
			return "/usr/sbin/" + file, nil
		}
		return "", errors.New("not found")
	}

	err := setupInboundNetworkWith(NetworkConfig{
		InboundID:           42,
		Port:                28443,
		Listen:              "0.0.0.0",
		ListenProtocolsMode: ListenProtocolsBoth,
	}, run, lookPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "nft add rule inet xui_trusttunnel input tcp dport 28443 accept comment tt-42") {
		t.Fatalf("expected nft tcp rule, got:\n%s", joined)
	}
	if !strings.Contains(joined, "ufw allow 28443/tcp comment tt-42") {
		t.Fatalf("expected additive ufw tcp rule when ufw is active, got:\n%s", joined)
	}
	if !strings.Contains(joined, "ufw allow 28443/udp comment tt-42") {
		t.Fatalf("expected additive ufw udp rule when ufw is active, got:\n%s", joined)
	}
}

func TestReconcileRemovesOrphanedDiskInstances(t *testing.T) {
	tmp := t.TempDir()
	orphanDir := filepath.Join(tmp, "instance-77")
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatalf("mkdir orphan: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "vpn.toml"), []byte("dummy"), 0o600); err != nil {
		t.Fatalf("write orphan file: %v", err)
	}

	var cleanedIDs []int
	mgr := NewManager()
	mgr.ConfigDir = tmp
	mgr.runner = fakeRunnerFunc(func(name string, args ...string) (string, error) {
		return "", nil
	})
	mgr.cleanupNetFn = func(cfg NetworkConfig, _ cmdRunner) {
		cleanedIDs = append(cleanedIDs, cfg.InboundID)
	}

	mgr.Reconcile(nil)

	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("expected orphan dir %s to be removed, stat err=%v", orphanDir, err)
	}
	if len(cleanedIDs) != 1 || cleanedIDs[0] != 77 {
		t.Fatalf("expected cleanupNetFn for inbound 77, got %v", cleanedIDs)
	}
}

type fakeRunnerFunc func(name string, args ...string) (string, error)

func (f fakeRunnerFunc) Run(name string, args ...string) (string, error) {
	return f(name, args...)
}
