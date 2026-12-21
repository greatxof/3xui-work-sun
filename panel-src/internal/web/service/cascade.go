package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
)

const (
	CascadeMaxBundleBytes = 256 * 1024
	CascadeCommandTimeout = 60 * time.Second
	CascadeWebTTOutDir    = "/var/lib/3xui-work-sun/cascade-trusttunnel"
	cascadeBundleSchema   = "cascade-bundle-v1"
)

var (
	ErrCascadeBusy         = errors.New("cascade operation is already in progress")
	ErrCascadeInvalidInput = errors.New("invalid cascade request")

	cascadeOpMu        sync.Mutex
	cascadeReconcileMu sync.RWMutex
)

// RLockCascadeReconcile is taken by background OpenVPN/TrustTunnel reconcile jobs
// so their periodic ticks do not race with cascade CLI state transitions.
func RLockCascadeReconcile() {
	cascadeReconcileMu.RLock()
}

// RUnlockCascadeReconcile releases the shared reconcile read lock.
func RUnlockCascadeReconcile() {
	cascadeReconcileMu.RUnlock()
}

// CascadeCLIRunner executes the 3xui-work-sun CLI without a shell.
type CascadeCLIRunner interface {
	Run(ctx context.Context, stdin []byte, args ...string) (stdout []byte, stderr []byte, err error)
}

type execCascadeCLIRunner struct{}

func resolveWorkSunCLIPath() string {
	for _, candidate := range []string{
		"/usr/local/bin/3xui-work-sun",
		"/opt/3xui-work-sun/bin/3xui-work-sun",
	} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	if found, err := exec.LookPath("3xui-work-sun"); err == nil {
		return found
	}
	return "/usr/local/bin/3xui-work-sun"
}

func (execCascadeCLIRunner) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, error) {
	bin := resolveWorkSunCLIPath()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 15 * time.Second
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

type CascadeTrunkStatus struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Port         int    `json:"port"`
	ServerName   string `json:"serverName"`
	OutboundTag  string `json:"outboundTag,omitempty"`
	Skipped      bool   `json:"skipped,omitempty"`
	SkipReason   string `json:"skipReason,omitempty"`
	Alive        *bool  `json:"alive,omitempty"`
	DelayMs      *int64 `json:"delayMs,omitempty"`
	LastSeenTime int64  `json:"lastSeenTime,omitempty"`
	LastTryTime  int64  `json:"lastTryTime,omitempty"`
}

type CascadeTrustTunnelItem struct {
	Tag              string  `json:"tag"`
	ListenPort       int     `json:"listenPort"`
	ExternalPort     int     `json:"externalPort"`
	IsMux443         bool    `json:"isMux443"`
	CustomSni        *string `json:"customSni"`
	UpstreamProtocol string  `json:"upstreamProtocol"`
	TlsProfile       string  `json:"tlsProfile"`
}

type CascadeInboundItem struct {
	ID       int    `json:"id"`
	Tag      string `json:"tag"`
	Remark   string `json:"remark"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Enable   bool   `json:"enable"`
}

type CascadeSetExitOptions struct {
	ExitID            string
	Label             string
	IPFamily          string
	TTPreset          string
	RoutingPreset     string
	EnableXhttp       *bool
	EnableVision      *bool
	EnableTrustTunnel *bool
	EnableHysteria2   bool
	EnableAmneziaWG   bool
}

type CascadeUpdateExitOptions struct {
	ExitID            string
	Label             *string
	IPFamily          string
	RoutingPreset     string
	EnableXhttp       *bool
	EnableVision      *bool
	EnableTrustTunnel *bool
	EnableHysteria2   *bool
	EnableAmneziaWG   *bool
}

type CascadeExitStatus struct {
	ExitID              string                   `json:"exitId"`
	Label               string                   `json:"label"`
	Slot                int                      `json:"slot"`
	LegacyTagLayout     bool                     `json:"legacyTagLayout,omitempty"`
	Enabled             bool                     `json:"enabled"`
	Mode                string                   `json:"mode"`
	IPFamily            string                   `json:"ipFamily,omitempty"`
	ResolvedExitAddress string                   `json:"resolvedExitAddress,omitempty"`
	ExitDomain          string                   `json:"exitDomain,omitempty"`
	FailClosed          bool                     `json:"failClosed"`
	TTPreset            string                   `json:"ttPreset,omitempty"`
	RoutingPreset       string                   `json:"routingPreset,omitempty"`
	CascadeXhttpPath    string                   `json:"cascadeXhttpPath,omitempty"`
	CascadeXhttpPort    int                      `json:"cascadeXhttpPort,omitempty"`
	AllocatedPorts      map[string]int           `json:"allocatedPorts,omitempty"`
	AwgSubnet           string                   `json:"awgSubnet,omitempty"`
	EnableXhttp         bool                     `json:"enableXhttp"`
	EnableVision        bool                     `json:"enableVision"`
	EnableTrustTunnel   bool                     `json:"enableTrustTunnel"`
	EnableHysteria2     bool                     `json:"enableHysteria2"`
	EnableAmneziaWG     bool                     `json:"enableAmneziaWG"`
	UpdatedAt           string                   `json:"updatedAt,omitempty"`
	Warnings            []string                 `json:"warnings"`
	CascadeInbounds     []CascadeInboundItem     `json:"cascadeInbounds"`
	XrayTrunks          []CascadeTrunkStatus     `json:"xrayTrunks"`
	TrustTunnelSuite    []CascadeTrustTunnelItem `json:"trustTunnelSuite"`
}

type CascadeStatus struct {
	SchemaVersion              string                   `json:"schemaVersion,omitempty"`
	Enabled                    bool                     `json:"enabled"`
	Mode                       string                   `json:"mode"`
	HasSavedExit               bool                     `json:"hasSavedExit"`
	MaxExits                   int                      `json:"maxExits,omitempty"`
	ExitCount                  int                      `json:"exitCount"`
	ActiveExitCount            int                      `json:"activeExitCount"`
	IsEntryActive              bool                     `json:"isEntryActive"`
	ExportRequiresEntryConfirm bool                     `json:"exportRequiresEntryConfirm"`
	Exits                      []CascadeExitStatus      `json:"exits"`
	ExitID                     string                   `json:"exitId,omitempty"`
	Label                      string                   `json:"label,omitempty"`
	IPFamily                   string                   `json:"ipFamily,omitempty"`
	ResolvedExitAddress        string                   `json:"resolvedExitAddress,omitempty"`
	ExitDomain                 string                   `json:"exitDomain,omitempty"`
	FailClosed                 bool                     `json:"failClosed"`
	TTPreset                   string                   `json:"ttPreset,omitempty"`
	RoutingPreset              string                   `json:"routingPreset,omitempty"`
	OutDir                     string                   `json:"outDir,omitempty"`
	UpdatedAt                  string                   `json:"updatedAt,omitempty"`
	Warnings                   []string                 `json:"warnings"`
	XrayTrunks                 []CascadeTrunkStatus     `json:"xrayTrunks"`
	TrustTunnelSuite           []CascadeTrustTunnelItem `json:"trustTunnelSuite"`
	CascadeInbounds            []CascadeInboundItem     `json:"cascadeInbounds"`
	NginxActive                *bool                    `json:"nginxActive"`
	NginxStreamSynced          *bool                    `json:"nginxStreamSynced"`
	NginxHttpSynced            *bool                    `json:"nginxHttpSynced"`
	NftablesRequired           bool                     `json:"nftablesRequired"`
	NftablesActive             *bool                    `json:"nftablesActive"`
	TrustTunnelProfileCount    int                      `json:"trustTunnelProfileCount"`
	HasCascadeArtifacts        bool                     `json:"hasCascadeArtifacts"`
	CanResync                  bool                     `json:"canResync"`
	CanExportExitBundle        bool                     `json:"canExportExitBundle"`
	CanExportDeBundle          bool                     `json:"canExportDeBundle"`
	RuDirectDomains            []string                 `json:"ruDirectDomains"`
	RuDirectCidrs              []string                 `json:"ruDirectCidrs"`
	XrayRunning                bool                     `json:"xrayRunning"`
}

type CascadeDryRunRelayedItem struct {
	Tag              string  `json:"tag"`
	Address          string  `json:"address"`
	CustomSni        *string `json:"customSni"`
	UpstreamProtocol string  `json:"upstreamProtocol"`
}

type CascadeDryRunResult struct {
	Status              string                     `json:"status"`
	ExitID              string                     `json:"exitId,omitempty"`
	Label               string                     `json:"label,omitempty"`
	Slot                int                        `json:"slot"`
	IsUpdate            bool                       `json:"isUpdate,omitempty"`
	Mode                string                     `json:"mode"`
	IPFamily            string                     `json:"ipFamily"`
	ResolvedExitAddress string                     `json:"resolvedExitAddress"`
	ExitDomain          string                     `json:"exitDomain"`
	XrayTrunks          []string                   `json:"xrayTrunks"`
	SkippedTrunks       []string                   `json:"skippedTrunks,omitempty"`
	Warnings            []string                   `json:"warnings,omitempty"`
	FailClosed          bool                       `json:"failClosed"`
	TTPreset            string                     `json:"ttPreset"`
	RoutingPreset       string                     `json:"routingPreset,omitempty"`
	CascadeXhttpPath    string                     `json:"cascadeXhttpPath,omitempty"`
	AllocatedPorts      map[string]int             `json:"allocatedPorts,omitempty"`
	AwgSubnet           string                     `json:"awgSubnet,omitempty"`
	PlannedCascadeTags  []string                   `json:"plannedCascadeTags,omitempty"`
	TrustTunnelRelayed  []CascadeDryRunRelayedItem `json:"trustTunnelRelayed"`
}

type CascadeService struct {
	runner         CascadeCLIRunner
	observatoryFn  func() []ObsTagSnapshot
	reconcileFn    func(restartXray bool) error
	xrayRunningFn  func() bool
	tempDirFn      func() string
	inboundService InboundService
	xrayService    XrayService
}

func NewCascadeService(observatoryFn func() []ObsTagSnapshot) *CascadeService {
	s := &CascadeService{
		runner:        execCascadeCLIRunner{},
		observatoryFn: observatoryFn,
		tempDirFn:     config.GetDBFolderPath,
	}
	s.xrayRunningFn = s.xrayService.IsXrayRunning
	s.reconcileFn = s.defaultReconcile
	return s
}

// NewCascadeServiceForTest creates a CascadeService backed by a custom CLI runner and temp directory.
func NewCascadeServiceForTest(runner CascadeCLIRunner, tempDir string) *CascadeService {
	return &CascadeService{
		runner:        runner,
		tempDirFn:     func() string { return tempDir },
		xrayRunningFn: func() bool { return true },
		reconcileFn:   func(bool) error { return nil },
	}
}

func (s *CascadeService) defaultReconcile(restartXray bool) error {
	if desiredTT, err := s.inboundService.DesiredTrustTunnelInstances(); err == nil {
		trusttunnel.GetManager().Reconcile(desiredTT)
	} else {
		logger.Warning("cascade reconcile: DesiredTrustTunnelInstances failed:", err)
	}
	if desiredOVPN, err := s.inboundService.DesiredOpenVPNInstances(); err == nil {
		openvpn.GetManager().Reconcile(desiredOVPN)
	} else {
		logger.Warning("cascade reconcile: DesiredOpenVPNInstances failed:", err)
	}
	if restartXray && s.xrayService.IsXrayRunning() {
		if err := s.xrayService.RestartXray(true); err != nil {
			return fmt.Errorf("xray restart after cascade update failed: %w", err)
		}
	}
	return nil
}

func parseCLIError(stdout, stderr []byte, runErr error) error {
	var errEnvelope struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	if len(stdout) > 0 && json.Unmarshal(stdout, &errEnvelope) == nil && strings.TrimSpace(errEnvelope.Error) != "" {
		return errors.New(strings.TrimSpace(errEnvelope.Error))
	}
	if msg := strings.TrimSpace(string(stderr)); msg != "" {
		return errors.New(msg)
	}
	if runErr != nil {
		return runErr
	}
	return errors.New("cascade CLI returned an error")
}

// ValidateCascadeBundleJSON performs fast schema pre-validation before invoking the CLI.
func ValidateCascadeBundleJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("%w: empty cascade bundle", ErrCascadeInvalidInput)
	}
	if len(trimmed) > CascadeMaxBundleBytes {
		return fmt.Errorf("%w: cascade bundle exceeds 256 KiB limit", ErrCascadeInvalidInput)
	}
	var doc struct {
		SchemaVersion string `json:"schemaVersion"`
		ExitNode      *struct {
			Domain string `json:"domain"`
			IPv4   string `json:"ipv4"`
			IPv6   string `json:"ipv6"`
		} `json:"exitNode"`
		XrayTrunks []json.RawMessage `json:"xrayTrunks"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return fmt.Errorf("%w: invalid JSON syntax", ErrCascadeInvalidInput)
	}
	if doc.SchemaVersion != cascadeBundleSchema {
		return fmt.Errorf("%w: unsupported schemaVersion %q (expected %q)", ErrCascadeInvalidInput, doc.SchemaVersion, cascadeBundleSchema)
	}
	if doc.ExitNode == nil || strings.TrimSpace(doc.ExitNode.Domain) == "" {
		return fmt.Errorf("%w: exitNode.domain is required", ErrCascadeInvalidInput)
	}
	if strings.TrimSpace(doc.ExitNode.IPv4) == "" && strings.TrimSpace(doc.ExitNode.IPv6) == "" {
		return fmt.Errorf("%w: exitNode must include ipv4 or ipv6", ErrCascadeInvalidInput)
	}
	if len(doc.XrayTrunks) == 0 {
		return fmt.Errorf("%w: xrayTrunks must not be empty", ErrCascadeInvalidInput)
	}
	return nil
}

func NormalizeCascadeIPFamily(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "ipv4", nil
	}
	switch v {
	case "ipv4", "ipv6", "auto":
		return v, nil
	default:
		return "", fmt.Errorf("%w: invalid ipFamily %q", ErrCascadeInvalidInput, raw)
	}
}

func NormalizeCascadeTTPreset(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "ru-direct", nil
	}
	switch v {
	case "ru-direct":
		return "ru-direct", nil
	case "full", "all-tunnel":
		return "full", nil
	default:
		return "", fmt.Errorf("%w: invalid ttPreset %q", ErrCascadeInvalidInput, raw)
	}
}

func NormalizeCascadeMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "cascade", "direct":
		return v, nil
	default:
		return "", fmt.Errorf("%w: invalid mode %q", ErrCascadeInvalidInput, raw)
	}
}

func outboundTagForTrunkKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "vless-tls-xhttp", "vless-reality-xhttp":
		return "exit-xhttp"
	case "vless-reality-vision":
		return "exit-vision"
	default:
		return ""
	}
}

func outboundTagForExitTrunk(exitID, kind string) string {
	cleanID := strings.ToLower(strings.TrimSpace(exitID))
	suffix := ""
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "vless-tls-xhttp", "vless-reality-xhttp":
		suffix = "xhttp"
	case "vless-reality-vision":
		suffix = "vision"
	default:
		return ""
	}
	if cleanID != "" {
		return "exit-" + cleanID + "-" + suffix
	}
	return "exit-" + suffix
}

func legacyOutboundTagForTrunkKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "vless-tls-xhttp", "vless-reality-xhttp":
		return "de-exit-xhttp"
	case "vless-reality-vision":
		return "de-exit-vision"
	default:
		return ""
	}
}

func enrichTrunksWithObservatory(trunks []CascadeTrunkStatus, exitID string, obsMap map[string]ObsTagSnapshot) {
	for i := range trunks {
		tag := strings.TrimSpace(trunks[i].OutboundTag)
		if tag == "" {
			tag = outboundTagForExitTrunk(exitID, trunks[i].Kind)
			trunks[i].OutboundTag = tag
		}
		if obsMap == nil || trunks[i].Skipped {
			continue
		}
		snap, ok := obsMap[tag]
		if !ok {
			if fallbackTag := outboundTagForTrunkKind(trunks[i].Kind); fallbackTag != "" {
				if s2, ok2 := obsMap[fallbackTag]; ok2 {
					snap, ok = s2, true
					trunks[i].OutboundTag = fallbackTag
				}
			}
		}
		if !ok {
			if legacyTag := legacyOutboundTagForTrunkKind(trunks[i].Kind); legacyTag != "" {
				if s3, ok3 := obsMap[legacyTag]; ok3 {
					snap, ok = s3, true
					trunks[i].OutboundTag = legacyTag
				}
			}
		}
		if ok {
			alive := snap.Alive
			delay := snap.Delay
			trunks[i].Alive = &alive
			trunks[i].DelayMs = &delay
			trunks[i].LastSeenTime = snap.LastSeenTime
			trunks[i].LastTryTime = snap.LastTryTime
		}
	}
}

func (s *CascadeService) enrichStatus(st *CascadeStatus) {
	if st == nil {
		return
	}
	if st.Exits == nil {
		st.Exits = []CascadeExitStatus{}
	}
	if st.Warnings == nil {
		st.Warnings = []string{}
	}
	if st.XrayTrunks == nil {
		st.XrayTrunks = []CascadeTrunkStatus{}
	}
	if st.TrustTunnelSuite == nil {
		st.TrustTunnelSuite = []CascadeTrustTunnelItem{}
	}
	if st.CascadeInbounds == nil {
		st.CascadeInbounds = []CascadeInboundItem{}
	}
	if st.RuDirectDomains == nil {
		st.RuDirectDomains = []string{}
	}
	if st.RuDirectCidrs == nil {
		st.RuDirectCidrs = []string{}
	}
	if s.xrayRunningFn != nil {
		st.XrayRunning = s.xrayRunningFn()
	}

	var obsMap map[string]ObsTagSnapshot
	if s.observatoryFn != nil {
		snaps := s.observatoryFn()
		if len(snaps) > 0 {
			obsMap = make(map[string]ObsTagSnapshot, len(snaps))
			for _, item := range snaps {
				obsMap[item.Tag] = item
			}
		}
	}
	enrichTrunksWithObservatory(st.XrayTrunks, st.ExitID, obsMap)
	for i := range st.Exits {
		if st.Exits[i].Warnings == nil {
			st.Exits[i].Warnings = []string{}
		}
		if st.Exits[i].CascadeInbounds == nil {
			st.Exits[i].CascadeInbounds = []CascadeInboundItem{}
		}
		if st.Exits[i].XrayTrunks == nil {
			st.Exits[i].XrayTrunks = []CascadeTrunkStatus{}
		}
		if st.Exits[i].TrustTunnelSuite == nil {
			st.Exits[i].TrustTunnelSuite = []CascadeTrustTunnelItem{}
		}
		enrichTrunksWithObservatory(st.Exits[i].XrayTrunks, st.Exits[i].ExitID, obsMap)
	}
}

func (s *CascadeService) GetStatus(ctx context.Context) (*CascadeStatus, error) {
	runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
	defer cancel()

	stdout, stderr, err := s.runner.Run(runCtx, nil, "cascade", "status", "--json")
	if err != nil {
		return nil, parseCLIError(stdout, stderr, err)
	}
	var st CascadeStatus
	if err := json.Unmarshal(stdout, &st); err != nil {
		return nil, fmt.Errorf("failed to parse cascade status: %w", err)
	}
	s.enrichStatus(&st)
	return &st, nil
}

func (s *CascadeService) ExportDEBundle(ctx context.Context) ([]byte, error) {
	return s.ExportDEBundleWithOptions(ctx, false)
}

func (s *CascadeService) ExportDEBundleWithOptions(ctx context.Context, confirmActiveEntry bool) ([]byte, error) {
	if !cascadeOpMu.TryLock() {
		return nil, ErrCascadeBusy
	}
	defer cascadeOpMu.Unlock()

	dir := s.tempDirFn()
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("panel state directory is not configured")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("prepare export directory: %w", err)
	}
	var randBuf [16]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return nil, fmt.Errorf("generate export token: %w", err)
	}
	tmpPath := filepath.Join(dir, ".cascade-export-"+hex.EncodeToString(randBuf[:])+".json")
	f, err := os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create temp export file: %w", err)
	}
	_ = f.Close()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
	defer cancel()

	args := []string{"cascade", "export-bundle", "--out", tmpPath}
	if confirmActiveEntry {
		args = append(args, "--allow-on-entry")
	}
	args = append(args, "--json")
	stdout, stderr, err := s.runner.Run(runCtx, nil, args...)
	if err != nil {
		return nil, parseCLIError(stdout, stderr, err)
	}
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("read exported bundle: %w", err)
	}
	if err := ValidateCascadeBundleJSON(data); err != nil {
		return nil, fmt.Errorf("exported bundle failed validation: %w", err)
	}
	return data, nil
}

func (s *CascadeService) buildSetExitArgs(opts CascadeSetExitOptions, dryRun bool) ([]string, error) {
	normFamily, err := NormalizeCascadeIPFamily(opts.IPFamily)
	if err != nil {
		return nil, err
	}
	routingRaw := strings.TrimSpace(opts.RoutingPreset)
	if routingRaw == "" {
		routingRaw = strings.TrimSpace(opts.TTPreset)
	}
	if routingRaw == "" {
		routingRaw = "full"
	}
	normRouting, err := NormalizeCascadeTTPreset(routingRaw)
	if err != nil {
		return nil, err
	}
	args := []string{
		"cascade", "set-exit",
		"--bundle", "-",
		"--ip-family", normFamily,
		"--routing-preset", normRouting,
		"--tt-preset", normRouting,
	}
	if eid := strings.TrimSpace(opts.ExitID); eid != "" {
		args = append(args, "--exit-id", eid)
	}
	if lbl := strings.TrimSpace(opts.Label); lbl != "" {
		args = append(args, "--label", lbl)
	}
	if opts.EnableXhttp != nil && !*opts.EnableXhttp {
		args = append(args, "--no-xhttp")
	}
	if opts.EnableVision != nil && !*opts.EnableVision {
		args = append(args, "--no-vision")
	}
	if opts.EnableTrustTunnel != nil && !*opts.EnableTrustTunnel {
		args = append(args, "--no-trusttunnel")
	} else {
		args = append(args, "--with-trusttunnel")
	}
	if opts.EnableHysteria2 {
		args = append(args, "--with-hysteria2")
	}
	if opts.EnableAmneziaWG {
		args = append(args, "--with-amneziawg")
	}
	if dryRun {
		args = append(args, "--dry-run")
	} else {
		args = append(args, "--out-dir", CascadeWebTTOutDir)
	}
	args = append(args, "--no-restart", "--json")
	return args, nil
}

func (s *CascadeService) DryRunWithOptions(ctx context.Context, rawBundle []byte, opts CascadeSetExitOptions) (*CascadeDryRunResult, error) {
	if err := ValidateCascadeBundleJSON(rawBundle); err != nil {
		return nil, err
	}
	args, err := s.buildSetExitArgs(opts, true)
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
	defer cancel()

	stdout, stderr, err := s.runner.Run(runCtx, bytes.TrimSpace(rawBundle), args...)
	if err != nil {
		return nil, parseCLIError(stdout, stderr, err)
	}
	var res CascadeDryRunResult
	if err := json.Unmarshal(stdout, &res); err != nil {
		return nil, fmt.Errorf("failed to parse cascade dry-run response: %w", err)
	}
	if res.XrayTrunks == nil {
		res.XrayTrunks = []string{}
	}
	if res.TrustTunnelRelayed == nil {
		res.TrustTunnelRelayed = []CascadeDryRunRelayedItem{}
	}
	return &res, nil
}

func (s *CascadeService) DryRun(ctx context.Context, rawBundle []byte, ipFamily, ttPreset string) (*CascadeDryRunResult, error) {
	return s.DryRunWithOptions(ctx, rawBundle, CascadeSetExitOptions{
		IPFamily: ipFamily,
		TTPreset: ttPreset,
	})
}

func (s *CascadeService) SetExitWithOptions(ctx context.Context, rawBundle []byte, opts CascadeSetExitOptions) (*CascadeStatus, error) {
	if err := ValidateCascadeBundleJSON(rawBundle); err != nil {
		return nil, err
	}
	args, err := s.buildSetExitArgs(opts, false)
	if err != nil {
		return nil, err
	}

	if !cascadeOpMu.TryLock() {
		return nil, ErrCascadeBusy
	}
	defer cascadeOpMu.Unlock()

	cascadeReconcileMu.Lock()
	var opErr error
	func() {
		defer cascadeReconcileMu.Unlock()
		runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
		defer cancel()

		stdout, stderr, runErr := s.runner.Run(runCtx, bytes.TrimSpace(rawBundle), args...)
		if runErr != nil {
			opErr = parseCLIError(stdout, stderr, runErr)
		}
		// Always reconcile in-memory managers even on rollback so runtime stays synced with DB.
		if s.reconcileFn != nil {
			if recErr := s.reconcileFn(true); recErr != nil && opErr == nil {
				opErr = recErr
			}
		}
	}()
	if opErr != nil {
		return nil, opErr
	}
	return s.GetStatus(ctx)
}

func (s *CascadeService) SetExit(ctx context.Context, rawBundle []byte, ipFamily, ttPreset string) (*CascadeStatus, error) {
	return s.SetExitWithOptions(ctx, rawBundle, CascadeSetExitOptions{
		IPFamily: ipFamily,
		TTPreset: ttPreset,
	})
}

func (s *CascadeService) UpdateExit(ctx context.Context, opts CascadeUpdateExitOptions) (*CascadeStatus, error) {
	eid := strings.TrimSpace(opts.ExitID)
	if eid == "" {
		return nil, fmt.Errorf("%w: exitId is required", ErrCascadeInvalidInput)
	}
	args := []string{"cascade", "update-exit", "--exit-id", eid}
	if opts.Label != nil {
		args = append(args, "--label", strings.TrimSpace(*opts.Label))
	}
	if strings.TrimSpace(opts.IPFamily) != "" {
		normFamily, err := NormalizeCascadeIPFamily(opts.IPFamily)
		if err != nil {
			return nil, err
		}
		args = append(args, "--ip-family", normFamily)
	}
	if strings.TrimSpace(opts.RoutingPreset) != "" {
		normRouting, err := NormalizeCascadeTTPreset(opts.RoutingPreset)
		if err != nil {
			return nil, err
		}
		args = append(args, "--routing-preset", normRouting)
	}
	if opts.EnableXhttp != nil {
		if *opts.EnableXhttp {
			args = append(args, "--with-xhttp")
		} else {
			args = append(args, "--no-xhttp")
		}
	}
	if opts.EnableVision != nil {
		if *opts.EnableVision {
			args = append(args, "--with-vision")
		} else {
			args = append(args, "--no-vision")
		}
	}
	if opts.EnableTrustTunnel != nil {
		if *opts.EnableTrustTunnel {
			args = append(args, "--with-trusttunnel")
		} else {
			args = append(args, "--no-trusttunnel")
		}
	}
	if opts.EnableHysteria2 != nil {
		if *opts.EnableHysteria2 {
			args = append(args, "--with-hysteria2")
		} else {
			args = append(args, "--no-hysteria2")
		}
	}
	if opts.EnableAmneziaWG != nil {
		if *opts.EnableAmneziaWG {
			args = append(args, "--with-amneziawg")
		} else {
			args = append(args, "--no-amneziawg")
		}
	}
	args = append(args, "--no-restart", "--json")

	if !cascadeOpMu.TryLock() {
		return nil, ErrCascadeBusy
	}
	defer cascadeOpMu.Unlock()

	cascadeReconcileMu.Lock()
	var opErr error
	func() {
		defer cascadeReconcileMu.Unlock()
		runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
		defer cancel()

		stdout, stderr, runErr := s.runner.Run(runCtx, nil, args...)
		if runErr != nil {
			opErr = parseCLIError(stdout, stderr, runErr)
		}
		if s.reconcileFn != nil {
			if recErr := s.reconcileFn(true); recErr != nil && opErr == nil {
				opErr = recErr
			}
		}
	}()
	if opErr != nil {
		return nil, opErr
	}
	return s.GetStatus(ctx)
}

func (s *CascadeService) SwitchMode(ctx context.Context, mode string) (*CascadeStatus, error) {
	return s.SwitchModeForExit(ctx, "", mode)
}

func (s *CascadeService) SwitchModeForExit(ctx context.Context, exitID, mode string) (*CascadeStatus, error) {
	normMode, err := NormalizeCascadeMode(mode)
	if err != nil {
		return nil, err
	}
	if !cascadeOpMu.TryLock() {
		return nil, ErrCascadeBusy
	}
	defer cascadeOpMu.Unlock()

	args := []string{"cascade", "mode", normMode}
	if eid := strings.TrimSpace(exitID); eid != "" {
		args = append(args, "--exit-id", eid)
	}
	args = append(args, "--no-restart", "--json")

	cascadeReconcileMu.Lock()
	var opErr error
	func() {
		defer cascadeReconcileMu.Unlock()
		runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
		defer cancel()

		stdout, stderr, runErr := s.runner.Run(runCtx, nil, args...)
		if runErr != nil {
			opErr = parseCLIError(stdout, stderr, runErr)
		}
		if s.reconcileFn != nil {
			if recErr := s.reconcileFn(true); recErr != nil && opErr == nil {
				opErr = recErr
			}
		}
	}()
	if opErr != nil {
		return nil, opErr
	}
	return s.GetStatus(ctx)
}

func (s *CascadeService) Resync(ctx context.Context) (*CascadeStatus, error) {
	if !cascadeOpMu.TryLock() {
		return nil, ErrCascadeBusy
	}
	defer cascadeOpMu.Unlock()

	cascadeReconcileMu.Lock()
	var opErr error
	func() {
		defer cascadeReconcileMu.Unlock()
		runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
		defer cancel()

		stdout, stderr, runErr := s.runner.Run(runCtx, nil, "cascade", "resync", "--no-restart", "--json")
		if runErr != nil {
			opErr = parseCLIError(stdout, stderr, runErr)
		}
		if s.reconcileFn != nil {
			if recErr := s.reconcileFn(true); recErr != nil && opErr == nil {
				opErr = recErr
			}
		}
	}()
	if opErr != nil {
		return nil, opErr
	}
	return s.GetStatus(ctx)
}

func (s *CascadeService) Delete(ctx context.Context) (*CascadeStatus, error) {
	return s.DeleteForExit(ctx, "")
}

func (s *CascadeService) DeleteForExit(ctx context.Context, exitID string) (*CascadeStatus, error) {
	if !cascadeOpMu.TryLock() {
		return nil, ErrCascadeBusy
	}
	defer cascadeOpMu.Unlock()

	args := []string{"cascade", "delete"}
	if eid := strings.TrimSpace(exitID); eid != "" {
		args = append(args, "--exit-id", eid)
	}
	args = append(args, "--no-restart", "--json")

	cascadeReconcileMu.Lock()
	var opErr error
	func() {
		defer cascadeReconcileMu.Unlock()
		runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
		defer cancel()

		stdout, stderr, runErr := s.runner.Run(runCtx, nil, args...)
		if runErr != nil {
			opErr = parseCLIError(stdout, stderr, runErr)
		}
		if s.reconcileFn != nil {
			if recErr := s.reconcileFn(true); recErr != nil && opErr == nil {
				opErr = recErr
			}
		}
	}()
	if opErr != nil {
		return nil, opErr
	}
	return s.GetStatus(ctx)
}

func (s *CascadeService) Disable(ctx context.Context, purgeState bool) (*CascadeStatus, error) {
	return s.DisableForExit(ctx, "", purgeState)
}

func (s *CascadeService) DisableForExit(ctx context.Context, exitID string, purgeState bool) (*CascadeStatus, error) {
	if !cascadeOpMu.TryLock() {
		return nil, ErrCascadeBusy
	}
	defer cascadeOpMu.Unlock()

	cascadeReconcileMu.Lock()
	var opErr error
	func() {
		defer cascadeReconcileMu.Unlock()
		runCtx, cancel := context.WithTimeout(ctx, CascadeCommandTimeout)
		defer cancel()

		args := []string{"cascade", "disable"}
		if eid := strings.TrimSpace(exitID); eid != "" {
			args = append(args, "--exit-id", eid)
		}
		if purgeState {
			args = append(args, "--purge-state")
		}
		args = append(args, "--no-restart", "--json")
		stdout, stderr, runErr := s.runner.Run(runCtx, nil, args...)
		if runErr != nil {
			opErr = parseCLIError(stdout, stderr, runErr)
		}
		if s.reconcileFn != nil {
			if recErr := s.reconcileFn(true); recErr != nil && opErr == nil {
				opErr = recErr
			}
		}
	}()
	if opErr != nil {
		return nil, opErr
	}
	return s.GetStatus(ctx)
}
