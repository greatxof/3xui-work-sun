package trusttunnel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

type SystemRunner interface {
	Run(name string, args ...string) (string, error)
}

type execSystemRunner struct{}

func (execSystemRunner) Run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

type managedInstance struct {
	id              int
	tag             string
	port            int
	listen          string
	configDigest    string
	usernameToEmail map[string]string
}

type Manager struct {
	mu           sync.Mutex
	ConfigDir    string
	ACMEDir      string
	runner       SystemRunner
	setupNetFn   func(cfg NetworkConfig, run cmdRunner) error
	cleanupNetFn func(cfg NetworkConfig, run cmdRunner)
	queryClients func(port int) ([]ClientMetric, error)

	managed        map[int]*managedInstance
	tracker        *TrafficTracker
	pendingIn      []InboundTrafficDelta
	pendingClients []ClientTrafficDelta
	lastStartErr   map[int]string
}

var (
	managerInstance *Manager
	managerOnce     sync.Once
)

func GetManager() *Manager {
	managerOnce.Do(func() {
		managerInstance = NewManager()
	})
	return managerInstance
}

func NewManager() *Manager {
	return &Manager{
		ConfigDir:    DefaultConfigDir,
		ACMEDir:      DefaultACMEDir,
		runner:       execSystemRunner{},
		setupNetFn:   SetupInboundNetwork,
		cleanupNetFn: CleanupInboundNetwork,
		queryClients: QueryClients,
		managed:      make(map[int]*managedInstance),
		tracker:      NewTrafficTracker(),
		lastStartErr: make(map[int]string),
	}
}

func digestStrings(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func (m *Manager) Ensure(inst Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureLocked(inst)
}

func (m *Manager) ensureLocked(inst Instance) error {
	if !inst.Enable {
		m.removeLocked(inst.Id)
		return nil
	}

	instDir := InstanceDir(m.ConfigDir, inst.Id)
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(instDir, 0o700)

	hostname := strings.Trim(strings.TrimSpace(inst.Settings.Hostname), "[]")
	if hostname == "" {
		hostname = strings.Trim(strings.TrimSpace(inst.ShareAddr), "[]")
	}
	if hostname == "" {
		hostname = fmt.Sprintf("tt-%d.local", inst.Id)
	}

	hostnames := CollectInstanceHostnames(inst, hostname)
	extraSANs := make([]string, 0, len(hostnames)+1)
	if len(hostnames) > 1 {
		extraSANs = append(extraSANs, hostnames[1:]...)
	}
	if sa := strings.Trim(strings.TrimSpace(inst.ShareAddr), "[]"); sa != "" {
		extraSANs = append(extraSANs, sa)
	}

	certPath, keyPath, useInlineFiles, err := ResolveServerTLS(&inst.Settings, hostname, m.ACMEDir, extraSANs...)
	if err != nil {
		return err
	}
	if useInlineFiles {
		certPath = filepath.Join(instDir, "server.crt")
		keyPath = filepath.Join(instDir, "server.key")
	}

	vpnTOML, err := RenderVPNTOML(inst, instDir)
	if err != nil {
		return err
	}
	hostsTOML, err := RenderHostsTOML(hostname, certPath, keyPath, hostnames[1:]...)
	if err != nil {
		return err
	}
	credsTOML := RenderCredentialsTOML(inst.ActiveClients)
	rulesTOML := RenderRulesTOML(inst)

	vpnPath := filepath.Join(instDir, "vpn.toml")
	hostsPath := filepath.Join(instDir, "hosts.toml")
	credsPath := filepath.Join(instDir, "credentials.toml")
	rulesPath := filepath.Join(instDir, "rules.toml")

	cfgDigest := digestStrings(vpnTOML, hostsTOML, credsTOML, rulesTOML, inst.Settings.ServerCert, inst.Settings.ServerKey)
	onDiskDigest := readOnDiskConfigDigest(vpnPath, hostsPath, credsPath, rulesPath, certPath, keyPath, useInlineFiles)

	if useInlineFiles {
		if err := atomicWriteFile(certPath, []byte(inst.Settings.ServerCert), 0o600); err != nil {
			return err
		}
		if err := atomicWriteFile(keyPath, []byte(inst.Settings.ServerKey), 0o600); err != nil {
			return err
		}
	}
	if err := atomicWriteFile(credsPath, []byte(credsTOML), 0o600); err != nil {
		return err
	}
	if err := atomicWriteFile(rulesPath, []byte(rulesTOML), 0o600); err != nil {
		return err
	}
	if err := atomicWriteFile(hostsPath, []byte(hostsTOML), 0o600); err != nil {
		return err
	}
	if err := atomicWriteFile(vpnPath, []byte(vpnTOML), 0o600); err != nil {
		return err
	}

	netCfg := NetworkConfig{
		InboundID:           inst.Id,
		Port:                inst.Port,
		Listen:              inst.Listen,
		ListenProtocolsMode: inst.Settings.EffectiveListenProtocolsMode(),
	}
	if err := m.setupNetFn(netCfg, m.runner.Run); err != nil {
		logger.Warningf("trusttunnel: inbound %d network setup failed: %v", inst.Id, err)
	}

	userMap := make(map[string]string, len(inst.Settings.Clients))
	for _, c := range inst.Settings.Clients {
		u := strings.ToLower(c.EffectiveUsername())
		if u != "" && c.Email != "" {
			userMap[u] = c.Email
		}
	}

	unit := UnitName(inst.Id)
	existing := m.managed[inst.Id]
	serviceActive := m.isUnitActiveLocked(unit)

	if existing != nil && existing.configDigest == cfgDigest && serviceActive {
		existing.tag = inst.Tag
		existing.port = inst.Port
		existing.listen = inst.Listen
		existing.usernameToEmail = userMap
		delete(m.lastStartErr, inst.Id)
		return nil
	}

	// Adopt an already-running systemd unit after x-ui restarts if config matches.
	if existing == nil && serviceActive && onDiskDigest == cfgDigest {
		m.managed[inst.Id] = &managedInstance{
			id:              inst.Id,
			tag:             inst.Tag,
			port:            inst.Port,
			listen:          inst.Listen,
			configDigest:    cfgDigest,
			usernameToEmail: userMap,
		}
		delete(m.lastStartErr, inst.Id)
		return nil
	}

	if out, err := m.runner.Run("systemctl", "restart", unit); err != nil {
		msg := fmt.Sprintf("%v (%s)", err, strings.TrimSpace(out))
		if m.lastStartErr[inst.Id] != msg {
			m.lastStartErr[inst.Id] = msg
			logger.Warningf("trusttunnel: start %s failed: %s", unit, msg)
		}
		if serviceActive && existing == nil {
			m.managed[inst.Id] = &managedInstance{
				id:              inst.Id,
				tag:             inst.Tag,
				port:            inst.Port,
				listen:          inst.Listen,
				configDigest:    onDiskDigest,
				usernameToEmail: userMap,
			}
		}
		return fmt.Errorf("trusttunnel: restart %s: %s", unit, msg)
	}
	_, _ = m.runner.Run("systemctl", "enable", unit)
	delete(m.lastStartErr, inst.Id)

	m.managed[inst.Id] = &managedInstance{
		id:              inst.Id,
		tag:             inst.Tag,
		port:            inst.Port,
		listen:          inst.Listen,
		configDigest:    cfgDigest,
		usernameToEmail: userMap,
	}
	return nil
}

func readOnDiskConfigDigest(vpnPath, hostsPath, credsPath, rulesPath, certPath, keyPath string, includeCerts bool) string {
	paths := []string{vpnPath, hostsPath, credsPath, rulesPath}
	parts := make([]string, 0, 6)
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		parts = append(parts, string(b))
	}
	if includeCerts {
		for _, p := range []string{certPath, keyPath} {
			b, err := os.ReadFile(p)
			if err != nil {
				return ""
			}
			parts = append(parts, string(b))
		}
	} else {
		parts = append(parts, "", "")
	}
	return digestStrings(parts...)
}

func (m *Manager) isUnitActiveLocked(unit string) bool {
	out, err := m.runner.Run("systemctl", "is-active", unit)
	return err == nil && strings.TrimSpace(out) == "active"
}

func (m *Manager) ReloadTLS(inboundID int) error {
	m.mu.Lock()
	runner := m.runner
	m.mu.Unlock()
	unit := UnitName(inboundID)
	if out, err := runner.Run("systemctl", "reload", unit); err != nil {
		return fmt.Errorf("trusttunnel: reload %s: %v (%s)", unit, err, strings.TrimSpace(out))
	}
	return nil
}

func (m *Manager) Remove(inboundID int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeLocked(inboundID)
}

func (m *Manager) removeLocked(inboundID int) {
	unit := UnitName(inboundID)
	_, _ = m.runner.Run("systemctl", "stop", unit)
	_, _ = m.runner.Run("systemctl", "disable", unit)
	_, _ = m.runner.Run("systemctl", "reset-failed", unit)

	netCfg := NetworkConfig{InboundID: inboundID}
	if existing, ok := m.managed[inboundID]; ok {
		netCfg.Port = existing.port
		netCfg.Listen = existing.listen
		delete(m.managed, inboundID)
	}
	m.cleanupNetFn(netCfg, m.runner.Run)
	if strings.TrimSpace(m.ConfigDir) != "" {
		_ = os.RemoveAll(InstanceDir(m.ConfigDir, inboundID))
	}
	m.tracker.ResetInbound(inboundID)
	delete(m.lastStartErr, inboundID)
}

func (m *Manager) discoverDiskInstanceIDsLocked() []int {
	if strings.TrimSpace(m.ConfigDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(m.ConfigDir)
	if err != nil {
		return nil
	}
	var ids []int
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "instance-") {
			continue
		}
		idStr := strings.TrimPrefix(entry.Name(), "instance-")
		if id, convErr := strconv.Atoi(idStr); convErr == nil && id > 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

func (m *Manager) Reconcile(desired []Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()

	want := make(map[int]struct{}, len(desired))
	for _, inst := range desired {
		want[inst.Id] = struct{}{}
		_ = m.ensureLocked(inst)
	}
	toRemove := make(map[int]struct{})
	for id := range m.managed {
		if _, ok := want[id]; !ok {
			toRemove[id] = struct{}{}
		}
	}
	for _, id := range m.discoverDiskInstanceIDsLocked() {
		if _, ok := want[id]; !ok {
			toRemove[id] = struct{}{}
		}
	}
	for id := range toRemove {
		m.removeLocked(id)
	}
}

func (m *Manager) RequeueTraffic(inDeltas []InboundTrafficDelta, clientDeltas []ClientTrafficDelta) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingIn = append(m.pendingIn, inDeltas...)
	m.pendingClients = append(m.pendingClients, clientDeltas...)
}

func (m *Manager) CollectAllTraffic() ([]InboundTrafficDelta, []ClientTrafficDelta, []string, []string) {
	m.mu.Lock()
	snapshot := make([]*managedInstance, 0, len(m.managed))
	for _, inst := range m.managed {
		cp := *inst
		snapshot = append(snapshot, &cp)
	}
	inDeltas := append([]InboundTrafficDelta(nil), m.pendingIn...)
	clientDeltas := append([]ClientTrafficDelta(nil), m.pendingClients...)
	m.pendingIn = nil
	m.pendingClients = nil
	queryFn := m.queryClients
	m.mu.Unlock()

	var onlineEmails []string
	var activeTags []string
	seenOnline := make(map[string]struct{})
	seenTags := make(map[string]struct{})

	for _, inst := range snapshot {
		metrics, err := queryFn(MetricsPort(inst.id))
		if err != nil {
			continue
		}
		inD, clDs, online := m.tracker.ComputeDeltas(inst.id, inst.tag, metrics, inst.usernameToEmail)
		if inD.Up > 0 || inD.Down > 0 {
			inDeltas = append(inDeltas, inD)
		}
		if len(clDs) > 0 {
			clientDeltas = append(clientDeltas, clDs...)
		}
		for _, em := range online {
			if _, ok := seenOnline[em]; !ok {
				seenOnline[em] = struct{}{}
				onlineEmails = append(onlineEmails, em)
			}
		}
		if len(online) > 0 || inD.Up > 0 || inD.Down > 0 {
			if inst.tag != "" {
				if _, ok := seenTags[inst.tag]; !ok {
					seenTags[inst.tag] = struct{}{}
					activeTags = append(activeTags, inst.tag)
				}
			}
		}
	}
	return inDeltas, clientDeltas, onlineEmails, activeTags
}
