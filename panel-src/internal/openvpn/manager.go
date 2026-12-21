package openvpn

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
	id           int
	tag          string
	port         int
	proto        string
	subnet       string
	subnetIPv6   string
	configDigest string
	crlDigest    string
	activeCNs    map[string]struct{}
}

type Manager struct {
	mu           sync.Mutex
	ConfigDir    string
	StatusDir    string
	runner       SystemRunner
	setupNetFn   func(cfg NetworkConfig, run cmdRunner) error
	cleanupNetFn func(cfg NetworkConfig, run cmdRunner)
	queryStatus  func(port int) ([]ClientSession, error)
	killClient   func(port int, cn string) error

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
		StatusDir:    DefaultStatusDir,
		runner:       execSystemRunner{},
		setupNetFn:   SetupInboundNetwork,
		cleanupNetFn: CleanupInboundNetwork,
		queryStatus:  QueryStatus2,
		killClient:   KillClient,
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
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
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
	if _, err := EnsureInboundPKI(&inst.Settings, inst.Tag); err != nil {
		return err
	}
	crlPEM, err := BuildCRL(inst.Settings.CACert, inst.Settings.CAKey, inst.RevokedSerials)
	if err != nil {
		return err
	}
	inst.Settings.CRLPem = crlPEM

	serverConf, err := RenderServerConfig(inst, m.ConfigDir, m.StatusDir)
	if err != nil {
		return err
	}

	confPath, caPath, certPath, keyPath, tlsPath, crlPath, statusPath := ServerFilePaths(m.ConfigDir, m.StatusDir, inst.Id)
	if err := os.MkdirAll(m.ConfigDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(m.StatusDir, 0o755); err != nil {
		return err
	}

	cfgDigest := digestStrings(serverConf, inst.Settings.CACert, inst.Settings.ServerCert, inst.Settings.ServerKey, inst.Settings.TLSKey)
	crlDigest := digestStrings(crlPEM)
	onDiskDigest := readOnDiskConfigDigest(confPath, caPath, certPath, keyPath, tlsPath)

	activeSet := make(map[string]struct{}, len(inst.ActiveClients))
	for _, c := range inst.ActiveClients {
		if c.Email != "" {
			activeSet[c.Email] = struct{}{}
		}
	}

	if err := atomicWriteFile(caPath, []byte(inst.Settings.CACert), 0o644); err != nil {
		return err
	}
	if err := atomicWriteFile(certPath, []byte(inst.Settings.ServerCert), 0o644); err != nil {
		return err
	}
	if err := atomicWriteFile(keyPath, []byte(inst.Settings.ServerKey), 0o600); err != nil {
		return err
	}
	if err := atomicWriteFile(tlsPath, []byte(inst.Settings.TLSKey), 0o600); err != nil {
		return err
	}
	if err := atomicWriteFile(crlPath, []byte(crlPEM), 0o644); err != nil {
		return err
	}
	if err := atomicWriteFile(confPath, []byte(serverConf), 0o644); err != nil {
		return err
	}
	// Ensure status file exists if panel polls before OpenVPN first writes it.
	if _, statErr := os.Stat(statusPath); os.IsNotExist(statErr) {
		_ = os.WriteFile(statusPath, []byte{}, 0o644)
	}

	netCfg := NetworkConfig{
		InboundID:  inst.Id,
		Port:       inst.Port,
		Proto:      NormalizeProto(inst.Settings.Proto),
		Subnet:     inst.Settings.Subnet,
		SubnetIPv6: inst.Settings.EffectiveSubnetIPv6(inst.Id),
	}
	if err := m.setupNetFn(netCfg, m.runner.Run); err != nil {
		logger.Warningf("openvpn: inbound %d network setup failed: %v", inst.Id, err)
	}

	unit := UnitName(inst.Id)
	existing := m.managed[inst.Id]
	serviceActive := m.isUnitActiveLocked(unit)

	if existing != nil && existing.configDigest == cfgDigest && serviceActive {
		for prevCN := range existing.activeCNs {
			if _, stillActive := activeSet[prevCN]; !stillActive {
				_ = m.killClient(ManagementPort(inst.Id), prevCN)
			}
		}
		existing.tag = inst.Tag
		existing.port = inst.Port
		existing.proto = netCfg.Proto
		existing.subnet = inst.Settings.Subnet
		existing.subnetIPv6 = netCfg.SubnetIPv6
		existing.crlDigest = crlDigest
		existing.activeCNs = activeSet
		delete(m.lastStartErr, inst.Id)
		return nil
	}

	if existing == nil && serviceActive && onDiskDigest == cfgDigest {
		m.managed[inst.Id] = &managedInstance{
			id:           inst.Id,
			tag:          inst.Tag,
			port:         inst.Port,
			proto:        netCfg.Proto,
			subnet:       inst.Settings.Subnet,
			subnetIPv6:   netCfg.SubnetIPv6,
			configDigest: cfgDigest,
			crlDigest:    crlDigest,
			activeCNs:    activeSet,
		}
		delete(m.lastStartErr, inst.Id)
		return nil
	}

	if out, err := m.runner.Run("systemctl", "restart", unit); err != nil {
		msg := fmt.Sprintf("%v (%s)", err, strings.TrimSpace(out))
		if m.lastStartErr[inst.Id] != msg {
			m.lastStartErr[inst.Id] = msg
			logger.Warningf("openvpn: start %s failed: %s", unit, msg)
		}
		if serviceActive && existing == nil {
			m.managed[inst.Id] = &managedInstance{
				id:           inst.Id,
				tag:          inst.Tag,
				port:         inst.Port,
				proto:        netCfg.Proto,
				subnet:       inst.Settings.Subnet,
				subnetIPv6:   netCfg.SubnetIPv6,
				configDigest: onDiskDigest,
				crlDigest:    crlDigest,
				activeCNs:    activeSet,
			}
		}
		return fmt.Errorf("openvpn: restart %s: %s", unit, msg)
	}
	_, _ = m.runner.Run("systemctl", "enable", unit)
	delete(m.lastStartErr, inst.Id)

	m.managed[inst.Id] = &managedInstance{
		id:           inst.Id,
		tag:          inst.Tag,
		port:         inst.Port,
		proto:        netCfg.Proto,
		subnet:       inst.Settings.Subnet,
		subnetIPv6:   netCfg.SubnetIPv6,
		configDigest: cfgDigest,
		crlDigest:    crlDigest,
		activeCNs:    activeSet,
	}
	return nil
}

func readOnDiskConfigDigest(confPath, caPath, certPath, keyPath, tlsPath string) string {
	paths := []string{confPath, caPath, certPath, keyPath, tlsPath}
	parts := make([]string, 0, len(paths))
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		parts = append(parts, string(b))
	}
	return digestStrings(parts...)
}

func (m *Manager) isUnitActiveLocked(unit string) bool {
	out, err := m.runner.Run("systemctl", "is-active", unit)
	return err == nil && strings.TrimSpace(out) == "active"
}

func (m *Manager) KillClients(inboundID int, commonNames []string) {
	if len(commonNames) == 0 {
		return
	}
	m.mu.Lock()
	killFn := m.killClient
	m.mu.Unlock()
	port := ManagementPort(inboundID)
	for _, cn := range commonNames {
		if strings.TrimSpace(cn) != "" {
			_ = killFn(port, cn)
		}
	}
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
	if mg, ok := m.managed[inboundID]; ok && mg != nil {
		netCfg.Port = mg.port
		netCfg.Proto = mg.proto
		netCfg.Subnet = mg.subnet
		netCfg.SubnetIPv6 = mg.subnetIPv6
	}
	m.cleanupNetFn(netCfg, m.runner.Run)

	confPath, caPath, certPath, keyPath, tlsPath, crlPath, statusPath := ServerFilePaths(m.ConfigDir, m.StatusDir, inboundID)
	for _, p := range []string{confPath, caPath, certPath, keyPath, tlsPath, crlPath, statusPath} {
		_ = os.Remove(p)
	}
	m.tracker.ForgetInbound(inboundID)
	delete(m.managed, inboundID)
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
	seen := make(map[int]struct{})
	var ids []int
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "server-") || !strings.HasSuffix(name, ".conf") {
			continue
		}
		idStr := strings.TrimSuffix(strings.TrimPrefix(name, "server-"), ".conf")
		if id, convErr := strconv.Atoi(idStr); convErr == nil && id > 0 {
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func (m *Manager) Reconcile(desired []Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()

	desiredByID := make(map[int]Instance, len(desired))
	for _, inst := range desired {
		desiredByID[inst.Id] = inst
	}
	toRemove := make(map[int]struct{})
	for id := range m.managed {
		if _, ok := desiredByID[id]; !ok {
			toRemove[id] = struct{}{}
		}
	}
	for _, id := range m.discoverDiskInstanceIDsLocked() {
		if _, ok := desiredByID[id]; !ok {
			toRemove[id] = struct{}{}
		}
	}
	for id := range toRemove {
		m.removeLocked(id)
	}
	for _, inst := range desired {
		_ = m.ensureLocked(inst)
	}
}

func (m *Manager) CollectAllTraffic() ([]InboundTrafficDelta, []ClientTrafficDelta, []string, []string) {
	m.mu.Lock()
	targets := make([]*managedInstance, 0, len(m.managed))
	for _, mg := range m.managed {
		cp := *mg
		targets = append(targets, &cp)
	}
	inDeltas := append([]InboundTrafficDelta(nil), m.pendingIn...)
	cDeltas := append([]ClientTrafficDelta(nil), m.pendingClients...)
	m.pendingIn = nil
	m.pendingClients = nil
	statusDir := m.StatusDir
	queryFn := m.queryStatus
	m.mu.Unlock()

	onlineEmails := make([]string, 0)
	activeTags := make([]string, 0)
	seenEmail := make(map[string]struct{})

	for _, mg := range targets {
		sessions, err := queryFn(ManagementPort(mg.id))
		if err != nil {
			_, _, _, _, _, _, statusPath := ServerFilePaths(m.ConfigDir, statusDir, mg.id)
			sessions, err = ReadStatus2File(statusPath)
			if err != nil {
				continue
			}
		}
		inD, cD, online := m.tracker.Observe(mg.id, mg.tag, sessions)
		if inD.Up > 0 || inD.Down > 0 {
			inDeltas = append(inDeltas, inD)
		}
		if len(cD) > 0 {
			cDeltas = append(cDeltas, cD...)
		}
		if len(online) > 0 {
			activeTags = append(activeTags, mg.tag)
			for _, email := range online {
				if _, ok := seenEmail[email]; !ok {
					seenEmail[email] = struct{}{}
					onlineEmails = append(onlineEmails, email)
				}
			}
		}
	}
	return inDeltas, cDeltas, onlineEmails, activeTags
}

func (m *Manager) RequeueTraffic(inDeltas []InboundTrafficDelta, cDeltas []ClientTrafficDelta) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingIn = append(m.pendingIn, inDeltas...)
	m.pendingClients = append(m.pendingClients, cDeltas...)
}
