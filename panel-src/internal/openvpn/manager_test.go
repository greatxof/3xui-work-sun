package openvpn

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeRunner struct {
	cmds      [][]string
	isActive  bool
	failStart bool
}

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	full := append([]string{name}, args...)
	f.cmds = append(f.cmds, full)
	if name == "systemctl" && len(args) >= 1 && args[0] == "is-active" {
		if f.isActive {
			return "active\n", nil
		}
		return "inactive\n", os.ErrNotExist
	}
	if name == "systemctl" && len(args) >= 1 && args[0] == "restart" {
		if f.failStart {
			return "failed", os.ErrInvalid
		}
		f.isActive = true
		return "", nil
	}
	return "", nil
}

func TestManagerLifecycleAndZeroDowntimeCRLRevoke(t *testing.T) {
	tmp := t.TempDir()
	runner := &fakeRunner{}
	var killed []string

	mgr := &Manager{
		ConfigDir:    filepath.Join(tmp, "cfg"),
		StatusDir:    filepath.Join(tmp, "run"),
		runner:       runner,
		setupNetFn:   func(id, port int, subnet string, run cmdRunner) error { return nil },
		cleanupNetFn: func(id, port int, subnet string, run cmdRunner) {},
		queryStatus:  func(port int) ([]ClientSession, error) { return nil, nil },
		killClient: func(port int, cn string) error {
			killed = append(killed, cn)
			return nil
		},
		managed:      make(map[int]*managedInstance),
		tracker:      NewTrafficTracker(),
		lastStartErr: make(map[int]string),
	}

	settings := InboundSettings{
		Subnet:      "10.8.0.0/24",
		DNS:         []string{"1.1.1.1"},
		TLSMode:     "tls-crypt",
		DataCiphers: DefaultDataCiphers,
		Clients: []ClientSettings{
			{Email: "alice", Enable: true, SubID: "sub1"},
			{Email: "bob", Enable: true, SubID: "sub2"},
		},
	}
	if _, err := EnsureInboundPKI(&settings, "in-41194-udp"); err != nil {
		t.Fatalf("EnsureInboundPKI: %v", err)
	}

	inst := Instance{
		Id:            8,
		Tag:           "in-41194-udp",
		Port:          41194,
		Enable:        true,
		Settings:      settings,
		ActiveClients: settings.Clients,
	}
	if err := mgr.Ensure(inst); err != nil {
		t.Fatalf("first Ensure: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mgr.ConfigDir, "server-8.conf")); err != nil {
		t.Fatalf("missing server-8.conf: %v", err)
	}

	// Disable bob -> CRL updated in place, kill bob sent, NO systemctl restart!
	runner.cmds = nil
	inst.ActiveClients = []ClientSettings{settings.Clients[0]}
	inst.RevokedSerials = []string{settings.Clients[1].Serial}
	if err := mgr.Ensure(inst); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	for _, cmd := range runner.cmds {
		if len(cmd) >= 2 && cmd[0] == "systemctl" && cmd[1] == "restart" {
			t.Fatalf("unexpected systemctl restart on CRL-only update: %v", cmd)
		}
	}
	if !slices.Equal(killed, []string{"bob"}) {
		t.Fatalf("expected kill bob, got %v", killed)
	}
	crlBytes, err := os.ReadFile(filepath.Join(mgr.ConfigDir, "crl-8.pem"))
	if err != nil || !strings.Contains(string(crlBytes), "X509 CRL") {
		t.Fatalf("expected valid crl-8.pem, err=%v", err)
	}

	// Remove cleans files and stops unit
	mgr.Remove(8)
	if _, err := os.Stat(filepath.Join(mgr.ConfigDir, "server-8.conf")); !os.IsNotExist(err) {
		t.Fatalf("expected server-8.conf removed, err=%v", err)
	}
}
