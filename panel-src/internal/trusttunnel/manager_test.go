package trusttunnel

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRunner struct {
	cmds   []string
	active map[string]bool
}

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
		if f.active[args[1]] {
			return "active\n", nil
		}
		return "inactive\n", fmt.Errorf("inactive")
	}
	if name == "systemctl" && len(args) >= 2 && args[0] == "restart" {
		f.active[args[1]] = true
		return "", nil
	}
	if name == "systemctl" && len(args) >= 2 && args[0] == "stop" {
		f.active[args[1]] = false
		return "", nil
	}
	return "", nil
}

func TestManagerEnsureAdoptsRunningUnitAfterPanelRestart(t *testing.T) {
	tmp := t.TempDir()
	runner := &fakeRunner{active: map[string]bool{}}

	certPEM, keyPEM, err := GenerateSelfSignedCert("vpn.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	inst := Instance{
		Id:     9,
		Tag:    "tt-28443",
		Port:   28443,
		Enable: true,
		Settings: InboundSettings{
			Hostname:   "vpn.example.com",
			TLSMode:    TLSModeSelfSigned,
			ServerCert: certPEM,
			ServerKey:  keyPEM,
			Clients: []ClientSettings{
				{Email: "starter-trusttunnel", Username: "starter-trusttunnel", Password: "pw1", Enable: true},
			},
		},
		ActiveClients: []ClientSettings{
			{Email: "starter-trusttunnel", Username: "starter-trusttunnel", Password: "pw1", Enable: true},
		},
	}

	mgr1 := NewManager()
	mgr1.ConfigDir = filepath.Join(tmp, "tt")
	mgr1.ACMEDir = filepath.Join(tmp, "acme")
	mgr1.runner = runner
	mgr1.setupNetFn = func(_ NetworkConfig, _ cmdRunner) error { return nil }
	mgr1.cleanupNetFn = func(_ NetworkConfig, _ cmdRunner) {}

	if err := mgr1.Ensure(inst); err != nil {
		t.Fatalf("mgr1.Ensure: %v", err)
	}

	// Simulate panel restart with a fresh Manager while systemd unit is still active.
	runner.cmds = nil
	mgr2 := NewManager()
	mgr2.ConfigDir = mgr1.ConfigDir
	mgr2.ACMEDir = mgr1.ACMEDir
	mgr2.runner = runner
	mgr2.setupNetFn = func(_ NetworkConfig, _ cmdRunner) error { return nil }
	mgr2.cleanupNetFn = func(_ NetworkConfig, _ cmdRunner) {}

	if err := mgr2.Ensure(inst); err != nil {
		t.Fatalf("mgr2.Ensure adopt: %v", err)
	}
	for _, c := range runner.cmds {
		if strings.Contains(c, "systemctl restart") {
			t.Fatalf("expected adoption without restart, got command: %s", c)
		}
	}
}

func TestNftFirewallSetupAndCleanup(t *testing.T) {
	var cmds []string
	run := func(name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if name == "nft" && len(args) > 0 && args[0] == "-a" {
			return `table inet xui_trusttunnel {
	chain input {
		tcp dport 28443 accept comment "tt-5" # handle 42
		udp dport 28443 accept comment "tt-5" # handle 43
	}
}`, nil
		}
		return "", nil
	}
	lookPath := func(file string) (string, error) {
		if file == "nft" {
			return "/usr/sbin/nft", nil
		}
		return "", fmt.Errorf("not found")
	}

	cfg := NetworkConfig{InboundID: 5, Port: 28443}
	if err := setupInboundNetworkWith(cfg, run, lookPath); err != nil {
		t.Fatalf("setupInboundNetworkWith: %v", err)
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "nft add rule inet xui_trusttunnel input tcp dport 28443 accept comment tt-5") {
		t.Fatalf("missing tcp nft rule:\n%s", joined)
	}
	if !strings.Contains(joined, "nft add rule inet xui_trusttunnel input udp dport 28443 accept comment tt-5") {
		t.Fatalf("missing udp nft rule:\n%s", joined)
	}
	if !strings.Contains(joined, "nft delete rule inet xui_trusttunnel input handle 42") {
		t.Fatalf("missing nft cleanup by handle:\n%s", joined)
	}
}

func TestNftFirewallSelectiveProtocolsAndLoopbackSkip(t *testing.T) {
	lookPath := func(file string) (string, error) {
		if file == "nft" {
			return "/usr/sbin/nft", nil
		}
		return "", fmt.Errorf("not found")
	}

	// http2_only must open TCP only.
	var tcpCmds []string
	runTCP := func(name string, args ...string) (string, error) {
		tcpCmds = append(tcpCmds, name+" "+strings.Join(args, " "))
		return "", nil
	}
	if err := setupInboundNetworkWith(NetworkConfig{
		InboundID:           7,
		Port:                28443,
		ListenProtocolsMode: ListenProtocolsHTTP2Only,
	}, runTCP, lookPath); err != nil {
		t.Fatalf("setupInboundNetworkWith http2_only: %v", err)
	}
	joinedTCP := strings.Join(tcpCmds, "\n")
	if !strings.Contains(joinedTCP, "tcp dport 28443") || strings.Contains(joinedTCP, "udp dport 28443") {
		t.Fatalf("http2_only must add only TCP rule:\n%s", joinedTCP)
	}

	// Loopback listener (127.0.0.1:19445 behind Nginx :443) must NOT add any external firewall rule.
	var lbCmds []string
	runLB := func(name string, args ...string) (string, error) {
		lbCmds = append(lbCmds, name+" "+strings.Join(args, " "))
		return "", nil
	}
	if err := setupInboundNetworkWith(NetworkConfig{
		InboundID:           8,
		Port:                19445,
		Listen:              LoopbackIP(),
		ListenProtocolsMode: ListenProtocolsHTTP2Only,
	}, runLB, lookPath); err != nil {
		t.Fatalf("setupInboundNetworkWith loopback: %v", err)
	}
	if strings.Contains(strings.Join(lbCmds, "\n"), "add rule") {
		t.Fatalf("loopback listener must not add external firewall rules:\n%s", strings.Join(lbCmds, "\n"))
	}
}

func TestManagerRemoveCleansFirewallEvenWhenNotManaged(t *testing.T) {
	runner := &fakeRunner{active: map[string]bool{}}
	cleanedID := 0
	mgr := NewManager()
	mgr.runner = runner
	mgr.cleanupNetFn = func(cfg NetworkConfig, _ cmdRunner) {
		cleanedID = cfg.InboundID
	}
	mgr.Remove(42)
	if cleanedID != 42 {
		t.Fatalf("expected cleanupNetFn called for unmanaged inbound 42, got %d", cleanedID)
	}
}
