package sub

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/netsafe"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

const (
	roscomvpnConfigSettingKey       = "roscomvpnConfig"
	roscomvpnSyncMetaSettingKey     = "roscomvpnSyncMeta"
	defaultRoscomvpnSyncIntervalHrs = 6
	mihomoRuleProviderIntervalSec   = 43200
	roscomvpnMaxJSONBytes           = 2 << 20
	roscomvpnMaxBinaryBytes         = 8 << 20
	roscomvpnMaxExtractedBytes      = 8 << 20
	roscomvpnMaxRedirects           = 5
)

var safeRoscomvpnMirrorFilenameRe = regexp.MustCompile(`^[a-z0-9._-]+\.(mrs|dat|yaml|json)$`)

// RoscomVPNConfig stores panel settings for hydraponique/roscomvpn-routing integration.
type RoscomVPNConfig struct {
	Enabled           bool   `json:"enabled"`
	AutoSync          bool   `json:"autoSync"`
	SyncIntervalHours int    `json:"syncIntervalHours"`
	UseLocalMirror    bool   `json:"useLocalMirror"`
	ClashSmartMode    bool   `json:"clashSmartMode"`
	HappProfile       string `json:"happProfile"` // default | whitelist | jsonsub | off
	IncyProfile       string `json:"incyProfile"` // default | whitelist | jsonsub | off
}

// DefaultRoscomVPNConfig returns the default roscomvpn-routing configuration (6h auto-sync).
func DefaultRoscomVPNConfig() RoscomVPNConfig {
	return RoscomVPNConfig{
		Enabled:           true,
		AutoSync:          true,
		SyncIntervalHours: defaultRoscomvpnSyncIntervalHrs,
		UseLocalMirror:    true,
		ClashSmartMode:    true,
		HappProfile:       "default",
		IncyProfile:       "default",
	}
}

func NormalizeRoscomVPNConfig(cfg *RoscomVPNConfig) {
	if cfg == nil {
		return
	}
	if cfg.SyncIntervalHours <= 0 {
		cfg.SyncIntervalHours = defaultRoscomvpnSyncIntervalHrs
	} else if cfg.SyncIntervalHours > 168 {
		cfg.SyncIntervalHours = 168
	}
	cfg.HappProfile = normalizeRoscomvpnProfile(cfg.HappProfile, "default")
	cfg.IncyProfile = normalizeRoscomvpnProfile(cfg.IncyProfile, "default")
}

func normalizeRoscomvpnProfile(raw, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "default", "whitelist", "jsonsub", "off":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return fallback
	}
}

// RoscomVPNCachedFile describes one locally mirrored file.
type RoscomVPNCachedFile struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	UpdatedAt int64  `json:"updatedAt"`
}

// RoscomVPNSyncMeta tracks synchronization state in the settings table.
type RoscomVPNSyncMeta struct {
	Status            string                         `json:"status"`
	LastSyncAt        int64                          `json:"lastSyncAt"`
	LastSyncedAt      string                         `json:"lastSyncedAt,omitempty"`
	NextSyncAt        string                         `json:"nextSyncAt,omitempty"`
	SyncIntervalHours int                            `json:"syncIntervalHours"`
	LastError         string                         `json:"lastError,omitempty"`
	SourceRepo        string                         `json:"sourceRepo"`
	Files             map[string]RoscomVPNCachedFile `json:"files,omitempty"`
}

// RoscomVPNEndpoints holds upstream URLs (overridable in unit tests).
type RoscomVPNEndpoints struct {
	HappJSON      map[string]string
	IncyJSON      map[string]string
	MihomoYAML    string
	GeoIPDat      string
	GeoIPSHA256   string
	GeoIPMihomo   string
	GeositeDat    string
	GeositeSHA256 string
	GeositeMihomo string
}

func DefaultRoscomVPNEndpoints() RoscomVPNEndpoints {
	const base = "https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main"
	return RoscomVPNEndpoints{
		HappJSON: map[string]string{
			"default":   base + "/HAPP/DEFAULT.JSON",
			"whitelist": base + "/HAPP/WHITELIST.JSON",
			"jsonsub":   base + "/HAPP/JSONSUB.JSON",
		},
		IncyJSON: map[string]string{
			"default":   base + "/INCY/DEFAULT.JSON",
			"whitelist": base + "/INCY/WHITELIST.JSON",
			"jsonsub":   base + "/INCY/JSONSUB.JSON",
		},
		MihomoYAML:    base + "/MIHOMO/default.yaml",
		GeoIPDat:      "https://github.com/hydraponique/roscomvpn-geoip/releases/latest/download/geoip.dat",
		GeoIPSHA256:   "https://github.com/hydraponique/roscomvpn-geoip/releases/latest/download/geoip.dat.sha256",
		GeoIPMihomo:   "https://github.com/hydraponique/roscomvpn-geoip/releases/latest/download/mihomo.tar.gz",
		GeositeDat:    "https://github.com/hydraponique/roscomvpn-geosite/releases/latest/download/geosite.dat",
		GeositeSHA256: "https://github.com/hydraponique/roscomvpn-geosite/releases/latest/download/geosite.dat.sha256",
		GeositeMihomo: "https://github.com/hydraponique/roscomvpn-geosite/releases/latest/download/mihomo.tar.gz",
	}
}

// RoscomVPNManager synchronizes, validates, caches, and serves roscomvpn-routing rulesets.
type RoscomVPNManager struct {
	mu                    sync.Mutex
	cacheDir              string
	client                *http.Client
	endpoints             RoscomVPNEndpoints
	persistDB             bool
	now                   func() time.Time
	urlValidator          func(context.Context, string) error
	schedMu               sync.Mutex
	schedCancel           context.CancelFunc
	schedDone             chan struct{}
	schedIntervalOverride time.Duration
	startupDelayOverride  time.Duration
}

// DefaultRoscomVPNManager is the shared panel instance.
var DefaultRoscomVPNManager = NewRoscomVPNManager("", nil, true)

// NewRoscomVPNManager builds a manager with SSRF-guarded HTTPS client by default.
func NewRoscomVPNManager(cacheDir string, client *http.Client, persistDB bool) *RoscomVPNManager {
	if client == nil {
		client = newSSRFSafeHTTPSClient(15 * time.Second)
	}
	return &RoscomVPNManager{
		cacheDir:     strings.TrimSpace(cacheDir),
		client:       client,
		endpoints:    DefaultRoscomVPNEndpoints(),
		persistDB:    persistDB,
		now:          time.Now,
		urlValidator: ValidateSSRFHTTPSURL,
	}
}

func newSSRFSafeHTTPSClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		DialContext:           ssrfStrictDialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= roscomvpnMaxRedirects {
				return errors.New("too many redirects")
			}
			return ValidateSSRFHTTPSURL(req.Context(), req.URL.String())
		},
	}
}

func ssrfStrictDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil && isStrictBlockedIP(ip) {
			return nil, fmt.Errorf("%w %s", netsafe.ErrPrivateAddressBlocked, ip.String())
		}
	}
	return netsafe.SSRFGuardedDialContext(netsafe.ContextWithAllowPrivate(ctx, false), network, addr)
}

func isStrictBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return netsafe.IsBlockedIP(ip) || ip.IsMulticast()
}

// ValidateSSRFHTTPSURL ensures a URL is strictly https:// and resolves only to non-internal IPs.
func ValidateSSRFHTTPSURL(ctx context.Context, rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("only https:// URLs are allowed (got %q)", u.Scheme)
	}
	hostname := strings.TrimSpace(u.Hostname())
	if hostname == "" {
		return errors.New("URL host is required")
	}
	if ip := net.ParseIP(hostname); ip != nil {
		if isStrictBlockedIP(ip) {
			return fmt.Errorf("%w %s", netsafe.ErrPrivateAddressBlocked, ip.String())
		}
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(lookupCtx, hostname)
	if err != nil {
		return fmt.Errorf("cannot resolve host %s: %w", hostname, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("host %s returned no IP addresses", hostname)
	}
	for _, entry := range ips {
		if isStrictBlockedIP(entry.IP) {
			return fmt.Errorf("%w %s for host %s", netsafe.ErrPrivateAddressBlocked, entry.IP.String(), hostname)
		}
	}
	return nil
}

func (m *RoscomVPNManager) resolvedCacheDir() string {
	if m.cacheDir != "" {
		return m.cacheDir
	}
	dbPath := strings.TrimSpace(config.GetDBPath())
	if dbPath != "" {
		return filepath.Join(filepath.Dir(dbPath), "routing-cache")
	}
	return filepath.Join(config.GetDBFolderPath(), "routing-cache")
}

// LoadConfig reads RoscomVPNConfig from the settings table or returns defaults.
func (m *RoscomVPNManager) LoadConfig() RoscomVPNConfig {
	cfg := DefaultRoscomVPNConfig()
	if !m.persistDB || database.GetDB() == nil {
		return cfg
	}
	raw, err := (&service.SettingService{}).GetSettingValue(roscomvpnConfigSettingKey)
	if err == nil && strings.TrimSpace(raw) != "" {
		if uErr := json.Unmarshal([]byte(raw), &cfg); uErr == nil {
			NormalizeRoscomVPNConfig(&cfg)
			return cfg
		}
	}
	return cfg
}

// SaveConfig validates and stores RoscomVPNConfig in the settings table.
func (m *RoscomVPNManager) SaveConfig(cfg RoscomVPNConfig) (RoscomVPNConfig, error) {
	NormalizeRoscomVPNConfig(&cfg)
	if !m.persistDB || database.GetDB() == nil {
		return cfg, nil
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	if err := (&service.SettingService{}).SaveSettingValue(roscomvpnConfigSettingKey, string(raw)); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// LoadSyncMeta returns persisted sync metadata and scans cacheDir for local files.
func (m *RoscomVPNManager) LoadSyncMeta() RoscomVPNSyncMeta {
	meta := RoscomVPNSyncMeta{
		Status:     "never_synced",
		SourceRepo: "hydraponique/roscomvpn-routing",
		Files:      map[string]RoscomVPNCachedFile{},
	}
	if m.persistDB && database.GetDB() != nil {
		if raw, err := (&service.SettingService{}).GetSettingValue(roscomvpnSyncMetaSettingKey); err == nil && strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &meta)
		}
	}
	if meta.Files == nil {
		meta.Files = map[string]RoscomVPNCachedFile{}
	}
	if meta.SourceRepo == "" {
		meta.SourceRepo = "hydraponique/roscomvpn-routing"
	}
	if entries, err := os.ReadDir(m.resolvedCacheDir()); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !safeRoscomvpnMirrorFilenameRe.MatchString(entry.Name()) {
				continue
			}
			if _, ok := meta.Files[entry.Name()]; !ok {
				if raw, rErr := os.ReadFile(filepath.Join(m.resolvedCacheDir(), entry.Name())); rErr == nil {
					sum := sha256.Sum256(raw)
					info, _ := entry.Info()
					var mod int64
					if info != nil {
						mod = info.ModTime().Unix()
					}
					meta.Files[entry.Name()] = RoscomVPNCachedFile{
						Name:      entry.Name(),
						SHA256:    hex.EncodeToString(sum[:]),
						Size:      int64(len(raw)),
						UpdatedAt: mod,
					}
				}
			}
		}
	}
	cfg := m.LoadConfig()
	intervalHours := cfg.SyncIntervalHours
	if intervalHours <= 0 {
		intervalHours = defaultRoscomvpnSyncIntervalHrs
	}
	meta.SyncIntervalHours = intervalHours
	if meta.LastSyncAt > 0 {
		lastTime := time.Unix(meta.LastSyncAt, 0).UTC()
		meta.LastSyncedAt = lastTime.Format(time.RFC3339)
		if cfg.Enabled && cfg.AutoSync {
			meta.NextSyncAt = lastTime.Add(time.Duration(intervalHours) * time.Hour).Format(time.RFC3339)
		}
	} else if cfg.Enabled && cfg.AutoSync {
		meta.NextSyncAt = m.now().UTC().Add(time.Duration(intervalHours) * time.Hour).Format(time.RFC3339)
	}
	return meta
}

func (m *RoscomVPNManager) saveSyncMeta(meta RoscomVPNSyncMeta) {
	if !m.persistDB || database.GetDB() == nil {
		return
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return
	}
	_ = (&service.SettingService{}).SaveSettingValue(roscomvpnSyncMetaSettingKey, string(raw))
}

func (m *RoscomVPNManager) fetchBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if m.client == nil {
		return nil, errors.New("http client not configured")
	}
	validator := m.urlValidator
	if validator == nil {
		validator = ValidateSSRFHTTPSURL
	}
	if err := validator(ctx, rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "3xui-work-sun-roscomvpn-sync/1.4")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("unexpected HTTP status %d for %s", resp.StatusCode, rawURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("response exceeds %d byte limit for %s", maxBytes, rawURL)
	}
	return body, nil
}

func atomicWriteFile(destPath string, data []byte) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-roscomvpn-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func parseSHA256Text(raw []byte) (string, error) {
	fields := strings.Fields(strings.TrimSpace(string(raw)))
	if len(fields) == 0 {
		return "", errors.New("empty sha256 file")
	}
	digest := strings.ToLower(strings.TrimSpace(fields[0]))
	if len(digest) != 64 {
		return "", fmt.Errorf("invalid sha256 length: %d", len(digest))
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", fmt.Errorf("invalid sha256 hex: %w", err)
	}
	return digest, nil
}

func extractSafeMRSArchive(tarGz []byte, prefix string) (map[string][]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		return nil, fmt.Errorf("open gzip archive: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	out := map[string][]byte{}
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unsafe tar entry type %v for %q", hdr.Typeflag, hdr.Name)
		}
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if strings.HasPrefix(clean, "/") || strings.Contains(clean, "..") {
			return nil, fmt.Errorf("unsafe tar path %q", hdr.Name)
		}
		base := filepath.Base(clean)
		if !strings.HasSuffix(base, ".mrs") {
			continue
		}
		targetName := prefix + "-" + strings.ToLower(base)
		if !safeRoscomvpnMirrorFilenameRe.MatchString(targetName) {
			continue
		}
		if hdr.Size < 0 || hdr.Size > roscomvpnMaxBinaryBytes {
			return nil, fmt.Errorf("mrs entry %q exceeds size limit", base)
		}
		data, err := io.ReadAll(io.LimitReader(tr, roscomvpnMaxBinaryBytes+1))
		if err != nil {
			return nil, err
		}
		totalBytes += int64(len(data))
		if totalBytes > roscomvpnMaxExtractedBytes {
			return nil, errors.New("total extracted mrs archive size exceeds limit")
		}
		out[targetName] = data
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("archive for %s contained no .mrs files", prefix)
	}
	return out, nil
}

func stageAndCommitFiles(cacheDir string, staged map[string][]byte) error {
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return err
	}
	stageDir, err := os.MkdirTemp(cacheDir, ".stage-roscomvpn-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)

	stagedNames := make([]string, 0, len(staged))
	for fname, data := range staged {
		if len(data) == 0 {
			return fmt.Errorf("empty artifact payload for %s", fname)
		}
		tmpPath := filepath.Join(stageDir, fname)
		if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
			return fmt.Errorf("stage write %s: %w", fname, err)
		}
		info, err := os.Stat(tmpPath)
		if err != nil || info.Size() == 0 || info.Size() != int64(len(data)) {
			return fmt.Errorf("stage verify %s failed", fname)
		}
		stagedNames = append(stagedNames, fname)
	}
	for _, fname := range stagedNames {
		if err := os.Rename(filepath.Join(stageDir, fname), filepath.Join(cacheDir, fname)); err != nil {
			return fmt.Errorf("commit %s: %w", fname, err)
		}
	}
	return nil
}

func validateRoscomvpnJSONObject(raw []byte) error {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return err
	}
	if len(obj) == 0 {
		return errors.New("empty json profile")
	}
	return nil
}

func (m *RoscomVPNManager) fetchJSONProfiles(
	ctx context.Context,
	prefix string,
	urls map[string]string,
	staged map[string][]byte,
) []string {
	var errs []string
	for name, u := range urls {
		raw, err := m.fetchBytes(ctx, u, roscomvpnMaxJSONBytes)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s-%s: %v", prefix, name, err))
			continue
		}
		if err := validateRoscomvpnJSONObject(raw); err != nil {
			errs = append(errs, fmt.Sprintf("%s-%s json: %v", prefix, name, err))
			continue
		}
		staged[prefix+"-"+name+".json"] = raw
	}
	return errs
}

func (m *RoscomVPNManager) fetchMihomoYAML(ctx context.Context, staged map[string][]byte) []string {
	if m.endpoints.MihomoYAML == "" {
		return nil
	}
	raw, err := m.fetchBytes(ctx, m.endpoints.MihomoYAML, roscomvpnMaxJSONBytes)
	if err != nil {
		return []string{fmt.Sprintf("mihomo-default.yaml: %v", err)}
	}
	var doc map[string]any
	if yErr := yaml.Unmarshal(raw, &doc); yErr != nil || len(doc) == 0 {
		return []string{fmt.Sprintf("mihomo-default.yaml parse: %v", yErr)}
	}
	staged["mihomo-default.yaml"] = raw
	return nil
}

func (m *RoscomVPNManager) fetchVerifiedDat(
	ctx context.Context,
	filename, datURL, shaURL string,
	staged map[string][]byte,
) []string {
	if datURL == "" {
		return nil
	}
	datRaw, err := m.fetchBytes(ctx, datURL, roscomvpnMaxBinaryBytes)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", filename, err)}
	}
	if shaURL != "" {
		if errMsg := m.verifyDatSHA256(ctx, filename, datRaw, shaURL); errMsg != "" {
			return []string{errMsg}
		}
	}
	staged[filename] = datRaw
	return nil
}

func (m *RoscomVPNManager) verifyDatSHA256(ctx context.Context, filename string, datRaw []byte, shaURL string) string {
	shaRaw, sErr := m.fetchBytes(ctx, shaURL, 1024)
	if sErr != nil {
		return fmt.Sprintf("%s.sha256: %v", filename, sErr)
	}
	want, pErr := parseSHA256Text(shaRaw)
	if pErr != nil {
		return fmt.Sprintf("%s.sha256 parse: %v", filename, pErr)
	}
	sum := sha256.Sum256(datRaw)
	got := hex.EncodeToString(sum[:])
	if got != want {
		return fmt.Sprintf("%s sha256 mismatch: got %s want %s", filename, got, want)
	}
	return ""
}

func (m *RoscomVPNManager) fetchMihomoArchives(ctx context.Context, staged map[string][]byte) []string {
	var errs []string
	for _, pair := range []struct {
		prefix string
		url    string
	}{
		{prefix: "geoip", url: m.endpoints.GeoIPMihomo},
		{prefix: "geosite", url: m.endpoints.GeositeMihomo},
	} {
		if pair.url == "" {
			continue
		}
		tgz, err := m.fetchBytes(ctx, pair.url, roscomvpnMaxBinaryBytes)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s-mihomo.tar.gz: %v", pair.prefix, err))
			continue
		}
		extracted, err := extractSafeMRSArchive(tgz, pair.prefix)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s-mihomo extract: %v", pair.prefix, err))
			continue
		}
		for fname, content := range extracted {
			staged[fname] = content
		}
	}
	return errs
}

func (m *RoscomVPNManager) fetchAllArtifacts(ctx context.Context) (map[string][]byte, []string) {
	staged := map[string][]byte{}
	var errs []string
	errs = append(errs, m.fetchJSONProfiles(ctx, "happ", m.endpoints.HappJSON, staged)...)
	errs = append(errs, m.fetchJSONProfiles(ctx, "incy", m.endpoints.IncyJSON, staged)...)
	errs = append(errs, m.fetchMihomoYAML(ctx, staged)...)
	errs = append(errs, m.fetchVerifiedDat(ctx, "geoip.dat", m.endpoints.GeoIPDat, m.endpoints.GeoIPSHA256, staged)...)
	errs = append(errs, m.fetchVerifiedDat(ctx, "geosite.dat", m.endpoints.GeositeDat, m.endpoints.GeositeSHA256, staged)...)
	errs = append(errs, m.fetchMihomoArchives(ctx, staged)...)
	return staged, errs
}

func normalizeSyncTrigger(trigger string) string {
	switch strings.ToLower(strings.TrimSpace(trigger)) {
	case "startup", "scheduled", "manual":
		return strings.ToLower(strings.TrimSpace(trigger))
	default:
		return "manual"
	}
}

// SyncNow fetches, validates, and atomically caches all roscomvpn-routing artifacts.
// On failure, existing valid cached files remain intact.
func (m *RoscomVPNManager) SyncNow(ctx context.Context) (RoscomVPNSyncMeta, error) {
	return m.SyncWithTrigger(ctx, "manual")
}

func (m *RoscomVPNManager) recordSyncFailure(
	meta RoscomVPNSyncMeta,
	hasWorkingCache bool,
	intervalHours int,
	errMsg string,
) (RoscomVPNSyncMeta, error) {
	if !hasWorkingCache {
		meta.Status = "error"
	} else if meta.Status == "" || meta.Status == "never_synced" {
		meta.Status = "ok"
	}
	meta.LastError = errMsg
	meta.NextSyncAt = m.now().UTC().Add(time.Duration(intervalHours) * time.Hour).Format(time.RFC3339)
	m.saveSyncMeta(meta)
	logger.Warningf("roscomvpn-routing sync failed: %s, keeping existing cache", errMsg)
	return meta, errors.New(errMsg)
}

// SyncWithTrigger executes a single-flight serialized sync with explicit trigger telemetry.
func (m *RoscomVPNManager) SyncWithTrigger(ctx context.Context, trigger string) (RoscomVPNSyncMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	trig := normalizeSyncTrigger(trigger)
	started := time.Now()
	cacheDir := m.resolvedCacheDir()
	staged, errs := m.fetchAllArtifacts(ctx)

	meta := m.LoadSyncMeta()
	cfg := m.LoadConfig()
	intervalHours := cfg.SyncIntervalHours
	if intervalHours <= 0 {
		intervalHours = defaultRoscomvpnSyncIntervalHrs
	}
	meta.SyncIntervalHours = intervalHours
	hasWorkingCache := len(meta.Files) > 0 && m.HasCachedGeoFiles()

	if len(staged) == 0 || (len(errs) > 0 && hasWorkingCache) {
		return m.recordSyncFailure(meta, hasWorkingCache, intervalHours, strings.Join(errs, "; "))
	}

	if err := stageAndCommitFiles(cacheDir, staged); err != nil {
		errs = append(errs, err.Error())
		return m.recordSyncFailure(meta, hasWorkingCache, intervalHours, strings.Join(errs, "; "))
	}

	nowUTC := m.now().UTC()
	nowUnix := nowUTC.Unix()
	for fname, data := range staged {
		sum := sha256.Sum256(data)
		meta.Files[fname] = RoscomVPNCachedFile{
			Name:      fname,
			SHA256:    hex.EncodeToString(sum[:]),
			Size:      int64(len(data)),
			UpdatedAt: nowUnix,
		}
	}
	meta.LastSyncAt = nowUnix
	meta.LastSyncedAt = nowUTC.Format(time.RFC3339)
	meta.NextSyncAt = nowUTC.Add(time.Duration(intervalHours) * time.Hour).Format(time.RFC3339)
	if len(errs) > 0 {
		meta.Status = "degraded"
		meta.LastError = strings.Join(errs, "; ")
		m.saveSyncMeta(meta)
		logger.Warningf("roscomvpn-routing sync failed: %s, keeping existing cache", meta.LastError)
		return meta, fmt.Errorf("roscomvpn partial sync: %s", meta.LastError)
	}
	meta.Status = "ok"
	meta.LastError = ""
	m.saveSyncMeta(meta)
	logger.Infof("roscomvpn-routing sync ok: files=%d, duration=%s, trigger=%s",
		len(meta.Files), time.Since(started).Round(time.Millisecond), trig)
	return meta, nil
}

func (m *RoscomVPNManager) isSyncDue(cfg RoscomVPNConfig, interval time.Duration) bool {
	if !cfg.Enabled || !cfg.AutoSync {
		return false
	}
	meta := m.LoadSyncMeta()
	if len(meta.Files) == 0 || !m.HasCachedGeoFiles() || !m.HasCachedMihomoRuleSets() {
		return true
	}
	if meta.LastSyncAt <= 0 {
		return true
	}
	return m.now().Sub(time.Unix(meta.LastSyncAt, 0)) >= interval
}

func (m *RoscomVPNManager) resolveAutoSyncTimings() (int, time.Duration, time.Duration) {
	cfg := m.LoadConfig()
	intervalHours := cfg.SyncIntervalHours
	if intervalHours <= 0 {
		intervalHours = defaultRoscomvpnSyncIntervalHrs
	}
	interval := time.Duration(intervalHours) * time.Hour
	if m.schedIntervalOverride > 0 {
		interval = m.schedIntervalOverride
	}
	startupDelay := 2 * time.Second
	if m.startupDelayOverride < 0 {
		startupDelay = 0
	} else if m.startupDelayOverride > 0 {
		startupDelay = m.startupDelayOverride
	}
	return intervalHours, interval, startupDelay
}

func (m *RoscomVPNManager) runAutoSyncLoop(
	ctx context.Context,
	done chan struct{},
	startupDelay, interval time.Duration,
) {
	defer close(done)
	if startupDelay > 0 {
		timer := time.NewTimer(startupDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	curCfg := m.LoadConfig()
	if curCfg.Enabled && curCfg.AutoSync && m.isSyncDue(curCfg, interval) {
		_, _ = m.SyncWithTrigger(ctx, "startup")
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCfg := m.LoadConfig()
			if tickCfg.Enabled && tickCfg.AutoSync {
				_, _ = m.SyncWithTrigger(ctx, "scheduled")
			}
		}
	}
}

// StartAutoSync launches the background 6h roscomvpn-routing sync scheduler.
func (m *RoscomVPNManager) StartAutoSync(parentCtx context.Context) {
	m.schedMu.Lock()
	if m.schedCancel != nil {
		m.schedMu.Unlock()
		return
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	m.schedCancel = cancel
	m.schedDone = done
	m.schedMu.Unlock()

	intervalHours, interval, startupDelay := m.resolveAutoSyncTimings()
	logger.Infof("roscomvpn-routing auto-sync scheduler started (interval=%dh)", intervalHours)
	go m.runAutoSyncLoop(ctx, done, startupDelay, interval)
}

// StopAutoSync cancels the background auto-sync goroutine and waits for exit.
func (m *RoscomVPNManager) StopAutoSync() {
	m.schedMu.Lock()
	cancel := m.schedCancel
	done := m.schedDone
	m.schedCancel = nil
	m.schedDone = nil
	m.schedMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// SyncIfDue refreshes roscomvpn-routing when autoSync is enabled and cache is stale or absent.
func (m *RoscomVPNManager) SyncIfDue(ctx context.Context) {
	cfg := m.LoadConfig()
	interval := time.Duration(cfg.SyncIntervalHours) * time.Hour
	if interval <= 0 {
		interval = defaultRoscomvpnSyncIntervalHrs * time.Hour
	}
	if !m.isSyncDue(cfg, interval) {
		return
	}
	_, _ = m.SyncWithTrigger(ctx, "scheduled")
}

func (m *RoscomVPNManager) readCachedFile(filename string) ([]byte, string, bool) {
	if !safeRoscomvpnMirrorFilenameRe.MatchString(filename) {
		return nil, "", false
	}
	full := filepath.Join(m.resolvedCacheDir(), filename)
	data, err := os.ReadFile(full)
	if err != nil || len(data) == 0 {
		return nil, "", false
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), true
}

// HasCachedGeoFiles reports whether both geoip.dat and geosite.dat exist in local cache.
func (m *RoscomVPNManager) HasCachedGeoFiles() bool {
	_, _, ok1 := m.readCachedFile("geoip.dat")
	_, _, ok2 := m.readCachedFile("geosite.dat")
	return ok1 && ok2
}

var requiredMihomoMRSFiles = []string{
	"geosite-private.mrs",
	"geoip-private.mrs",
	"geosite-category-ru.mrs",
	"geosite-whitelist.mrs",
	"geoip-direct.mrs",
	"geosite-category-ads.mrs",
	"geosite-win-spy.mrs",
	"geosite-youtube.mrs",
	"geosite-telegram.mrs",
	"geosite-github.mrs",
	"geosite-google-play.mrs",
	"geosite-microsoft.mrs",
	"geosite-apple.mrs",
}

// HasCachedMihomoRuleSets reports whether all core .mrs files for Mihomo are cached locally.
func (m *RoscomVPNManager) HasCachedMihomoRuleSets() bool {
	for _, f := range requiredMihomoMRSFiles {
		if _, _, ok := m.readCachedFile(f); !ok {
			return false
		}
	}
	return true
}

// ServeMirrorFile serves a cached roscomvpn-routing file safely over HTTP/HTTPS.
func (m *RoscomVPNManager) ServeMirrorFile(filename string) (data []byte, contentType string, etag string, ok bool) {
	if !safeRoscomvpnMirrorFilenameRe.MatchString(filename) {
		return nil, "", "", false
	}
	raw, digest, found := m.readCachedFile(filename)
	if !found {
		return nil, "", "", false
	}
	switch {
	case strings.HasSuffix(filename, ".json"):
		contentType = "application/json; charset=utf-8"
	case strings.HasSuffix(filename, ".yaml"):
		contentType = "application/yaml; charset=utf-8"
	default:
		contentType = "application/octet-stream"
	}
	return raw, contentType, `"` + digest + `"`, true
}

func offlineFallbackProfileMap(name string) map[string]any {
	directSites := []string{
		"geosite:private",
		"domain:ru",
		"domain:xn--p1ai",
		"domain:sberbank.ru",
		"domain:tbank.ru",
		"domain:vtb.ru",
		"domain:alfabank.ru",
		"domain:gosuslugi.ru",
		"domain:nalog.ru",
		"domain:yandex.ru",
		"domain:vk.com",
		"domain:ozon.ru",
		"domain:wildberries.ru",
	}
	if name == "whitelist" {
		directSites = []string{"geosite:private", "domain:gosuslugi.ru", "domain:nalog.ru", "domain:sberbank.ru"}
	}
	proxySites := append([]string{
		"domain:youtube.com",
		"domain:googlevideo.com",
		"domain:ytimg.com",
		"domain:telegram.org",
		"domain:t.me",
		"domain:github.com",
		"domain:instagram.com",
		"domain:facebook.com",
		"domain:discord.com",
		"domain:x.com",
	}, service.WarpPresetAIDomains()...)
	for i, d := range proxySites {
		if !strings.Contains(d, ":") {
			proxySites[i] = "domain:" + d
		}
	}
	remoteDNS := net.IPv4(8, 8, 8, 8).String()
	domesticDNS := net.IPv4(77, 88, 8, 8).String()
	cidrStr := func(a, b, c, d byte, bits int) string {
		return (&net.IPNet{IP: net.IPv4(a, b, c, d), Mask: net.CIDRMask(bits, 32)}).String()
	}
	return map[string]any{
		"Name":              "RoscomVPN-Fallback",
		"GlobalProxy":       "true",
		"UseChunkFiles":     "true",
		"RemoteDns":         remoteDNS,
		"DomesticDns":       domesticDNS,
		"RemoteDNSType":     "DoH",
		"RemoteDNSDomain":   "https://" + remoteDNS + "/dns-query",
		"RemoteDNSIP":       remoteDNS,
		"DomesticDNSType":   "DoH",
		"DomesticDNSDomain": "https://" + domesticDNS + "/dns-query",
		"DomesticDNSIP":     domesticDNS,
		"RouteOrder":        "block-proxy-direct",
		"DirectSites":       directSites,
		"DirectIp": []string{
			"geoip:private",
			cidrStr(10, 0, 0, 0, 8),
			cidrStr(172, 16, 0, 0, 12),
			cidrStr(192, 168, 0, 0, 16),
			cidrStr(127, 0, 0, 0, 8),
		},
		"ProxySites":     proxySites,
		"ProxyIp":        []string{},
		"BlockSites":     []string{"geosite:category-ads"},
		"BlockIp":        []string{},
		"DomainStrategy": "IPIfNonMatch",
		"FakeDNS":        "false",
	}
}

// BuildRoutingDeeplink constructs a happ:// or incy:// deeplink from cached roscomvpn-routing
// JSON (rewriting Geoipurl/Geositeurl to the local mirror when enabled and cached) or offline fallback.
func (m *RoscomVPNManager) BuildRoutingDeeplink(scheme, profile, mirrorBaseURL string, useLocalMirror bool) (string, bool) {
	prof := normalizeRoscomvpnProfile(profile, "default")
	if prof == "off" {
		return "", false
	}
	prefix := "happ"
	filePrefix := "happ"
	if strings.EqualFold(scheme, "incy") {
		prefix = "incy"
		filePrefix = "incy"
	}

	var doc map[string]any
	cached := false
	if raw, _, ok := m.readCachedFile(filePrefix + "-" + prof + ".json"); ok {
		if err := json.Unmarshal(raw, &doc); err == nil && len(doc) > 0 {
			cached = true
		}
	}
	if doc == nil {
		doc = offlineFallbackProfileMap(prof)
	}
	if useLocalMirror && mirrorBaseURL != "" && m.HasCachedGeoFiles() {
		base := strings.TrimRight(mirrorBaseURL, "/") + "/"
		doc["Geoipurl"] = base + "geoip.dat"
		doc["Geositeurl"] = base + "geosite.dat"
	}
	compact, err := json.Marshal(doc)
	if err != nil {
		return "", false
	}
	return prefix + "://routing/onadd/" + base64.StdEncoding.EncodeToString(compact), cached
}

// BuildSmartMihomoOverlay constructs proxy-groups, dns, rule-providers, and rules for Mihomo.
// All proxy names are placed cleanly into Auto (url-test), Fallback (fallback), Proxy (select), AI (select).
func (m *RoscomVPNManager) BuildSmartMihomoOverlay(
	orderedProxyNames []string,
	mirrorBaseURL string,
	useLocalMirror bool,
) map[string]any {
	selectList := make([]string, 0, len(orderedProxyNames)+3)
	selectList = append(selectList, "⚡ Auto", "🛡️ Fallback", "🏠 Direct")
	selectList = append(selectList, orderedProxyNames...)

	aiList := make([]string, 0, len(orderedProxyNames)+2)
	aiList = append(aiList, "🛡️ Fallback", "🚀 Proxy")
	aiList = append(aiList, orderedProxyNames...)

	autoProxies := slices.Clone(orderedProxyNames)
	fallbackProxies := slices.Clone(orderedProxyNames)
	if len(autoProxies) == 0 {
		autoProxies = []string{"DIRECT"}
		fallbackProxies = []string{"DIRECT"}
	}

	groups := []map[string]any{
		{
			"name":    "🚀 Proxy",
			"type":    "select",
			"proxies": selectList,
		},
		{
			"name":      "⚡ Auto",
			"type":      "url-test",
			"url":       "https://www.gstatic.com/generate_204",
			"interval":  300,
			"tolerance": 50,
			"proxies":   autoProxies,
		},
		{
			"name":     "🛡️ Fallback",
			"type":     "fallback",
			"url":      "https://www.gstatic.com/generate_204",
			"interval": 300,
			"proxies":  fallbackProxies,
		},
		{
			"name":    "🤖 AI",
			"type":    "select",
			"proxies": aiList,
		},
		{
			"name":    "🏠 Direct",
			"type":    "select",
			"proxies": []string{"DIRECT"},
		},
	}

	remoteDNS := net.IPv4(8, 8, 8, 8).String()
	domesticDNS := net.IPv4(77, 88, 8, 8).String()
	cidrStr := func(a, b, c, d byte, bits int) string {
		return (&net.IPNet{IP: net.IPv4(a, b, c, d), Mask: net.CIDRMask(bits, 32)}).String()
	}
	fakeIPHost := fmt.Sprintf("%s/16", net.IPv4(198, 18, 0, 1).String())

	dnsSection := map[string]any{
		"enable":        true,
		"ipv6":          false,
		"enhanced-mode": "fake-ip",
		"fake-ip-range": fakeIPHost,
		"fake-ip-filter": []string{
			"*.lan",
			"*.local",
			"*.arpa",
			"time.*.com",
			"ntp.*.com",
			"*.ru",
			"*.xn--p1ai",
			"*.gosuslugi.ru",
			"*.sberbank.ru",
			"*.tbank.ru",
			"*.vtb.ru",
		},
		"default-nameserver": []string{
			domesticDNS,
			remoteDNS,
		},
		"direct-nameserver": []string{
			"https://" + domesticDNS + "/dns-query",
		},
		"nameserver": []string{
			"https://" + remoteDNS + "/dns-query",
		},
	}

	aiDomains := service.WarpPresetAIDomains()
	rules := make([]string, 0, 64)
	rules = append(rules,
		"IP-CIDR,"+cidrStr(10, 0, 0, 0, 8)+",DIRECT,no-resolve",
		"IP-CIDR,"+cidrStr(172, 16, 0, 0, 12)+",DIRECT,no-resolve",
		"IP-CIDR,"+cidrStr(192, 168, 0, 0, 16)+",DIRECT,no-resolve",
		"IP-CIDR,"+cidrStr(127, 0, 0, 0, 8)+",DIRECT,no-resolve",
	)
	for _, d := range aiDomains {
		rules = append(rules, "DOMAIN-SUFFIX,"+d+",🤖 AI")
	}

	var providers map[string]any
	if m.HasCachedMihomoRuleSets() && (!useLocalMirror || mirrorBaseURL != "") {
		providerURL := func(localFile, upstreamURL string) string {
			if useLocalMirror && mirrorBaseURL != "" {
				return strings.TrimRight(mirrorBaseURL, "/") + "/" + localFile
			}
			return upstreamURL
		}
		makeProvider := func(behavior, localFile, upstreamURL string, interval int) map[string]any {
			return map[string]any{
				"type":     "http",
				"behavior": behavior,
				"format":   "mrs",
				"url":      providerURL(localFile, upstreamURL),
				"path":     "./ruleset/" + localFile,
				"interval": interval,
			}
		}
		const gsBase = "https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geosite/release/mihomo/"
		const giBase = "https://cdn.jsdelivr.net/gh/hydraponique/roscomvpn-geoip/release/mihomo/"
		providers = map[string]any{
			"private-domains": makeProvider("domain", "geosite-private.mrs", gsBase+"private.mrs", mihomoRuleProviderIntervalSec),
			"private-ips":     makeProvider("ipcidr", "geoip-private.mrs", giBase+"private.mrs", mihomoRuleProviderIntervalSec),
			"category-ru":     makeProvider("domain", "geosite-category-ru.mrs", gsBase+"category-ru.mrs", mihomoRuleProviderIntervalSec),
			"whitelist":       makeProvider("domain", "geosite-whitelist.mrs", gsBase+"whitelist.mrs", mihomoRuleProviderIntervalSec),
			"direct-ips":      makeProvider("ipcidr", "geoip-direct.mrs", giBase+"direct.mrs", mihomoRuleProviderIntervalSec),
			"category-ads":    makeProvider("domain", "geosite-category-ads.mrs", gsBase+"category-ads.mrs", mihomoRuleProviderIntervalSec),
			"win-spy":         makeProvider("domain", "geosite-win-spy.mrs", gsBase+"win-spy.mrs", mihomoRuleProviderIntervalSec),
			"youtube":         makeProvider("domain", "geosite-youtube.mrs", gsBase+"youtube.mrs", mihomoRuleProviderIntervalSec),
			"telegram":        makeProvider("domain", "geosite-telegram.mrs", gsBase+"telegram.mrs", mihomoRuleProviderIntervalSec),
			"github":          makeProvider("domain", "geosite-github.mrs", gsBase+"github.mrs", mihomoRuleProviderIntervalSec),
			"google-play":     makeProvider("domain", "geosite-google-play.mrs", gsBase+"google-play.mrs", mihomoRuleProviderIntervalSec),
			"microsoft":       makeProvider("domain", "geosite-microsoft.mrs", gsBase+"microsoft.mrs", mihomoRuleProviderIntervalSec),
			"apple":           makeProvider("domain", "geosite-apple.mrs", gsBase+"apple.mrs", mihomoRuleProviderIntervalSec),
		}
		rules = append(rules,
			"RULE-SET,private-ips,DIRECT,no-resolve",
			"RULE-SET,private-domains,DIRECT",
			"RULE-SET,category-ads,REJECT",
			"RULE-SET,win-spy,REJECT",
			"RULE-SET,youtube,🚀 Proxy",
			"RULE-SET,telegram,🚀 Proxy",
			"RULE-SET,github,🚀 Proxy",
			"RULE-SET,google-play,🚀 Proxy",
			"RULE-SET,microsoft,🏠 Direct",
			"RULE-SET,apple,🏠 Direct",
			"RULE-SET,category-ru,🏠 Direct",
			"RULE-SET,whitelist,🏠 Direct",
			"RULE-SET,direct-ips,🏠 Direct,no-resolve",
			"MATCH,🚀 Proxy",
		)
	} else {
		// Compact offline fallback when cache has not been synced yet.
		rules = append(rules,
			"DOMAIN-SUFFIX,ru,🏠 Direct",
			"DOMAIN-SUFFIX,xn--p1ai,🏠 Direct",
			"DOMAIN-SUFFIX,sberbank.ru,🏠 Direct",
			"DOMAIN-SUFFIX,tbank.ru,🏠 Direct",
			"DOMAIN-SUFFIX,vtb.ru,🏠 Direct",
			"DOMAIN-SUFFIX,alfabank.ru,🏠 Direct",
			"DOMAIN-SUFFIX,gosuslugi.ru,🏠 Direct",
			"DOMAIN-SUFFIX,nalog.ru,🏠 Direct",
			"DOMAIN-SUFFIX,youtube.com,🚀 Proxy",
			"DOMAIN-SUFFIX,googlevideo.com,🚀 Proxy",
			"DOMAIN-SUFFIX,instagram.com,🚀 Proxy",
			"DOMAIN-SUFFIX,facebook.com,🚀 Proxy",
			"DOMAIN-SUFFIX,discord.com,🚀 Proxy",
			"DOMAIN-SUFFIX,x.com,🚀 Proxy",
			"DOMAIN-SUFFIX,github.com,🚀 Proxy",
			"MATCH,🚀 Proxy",
		)
	}

	out := map[string]any{
		"proxy-groups": groups,
		"dns":          dnsSection,
		"rules":        rules,
	}
	if len(providers) > 0 {
		out["rule-providers"] = providers
	}
	return out
}

// nodePriorityRank orders nodes cleanly: h2Flow (1) -> REALITY Vision (2) -> Hysteria2 (3) -> VLESS (4) -> WireGuard (5) -> others (6).
func clashProxyPriorityRank(proxy map[string]any) int {
	typ := strings.ToLower(fmt.Sprint(proxy["type"]))
	name := strings.ToLower(fmt.Sprint(proxy["name"]))
	if typ == "vless" {
		if strings.Contains(name, "h2flow") {
			return 1
		}
		if strings.EqualFold(fmt.Sprint(proxy["flow"]), "xtls-rprx-vision") || strings.Contains(name, "vision") {
			return 2
		}
		return 4
	}
	if typ == "hysteria2" {
		return 3
	}
	if typ == "wireguard" {
		return 5
	}
	return 6
}

func sortClashProxiesByPriority(proxies []map[string]any) []map[string]any {
	out := slices.Clone(proxies)
	sort.SliceStable(out, func(i, j int) bool {
		if isDummyProxy(out[i]) != isDummyProxy(out[j]) {
			return isDummyProxy(out[i])
		}
		ri := clashProxyPriorityRank(out[i])
		rj := clashProxyPriorityRank(out[j])
		if ri != rj {
			return ri < rj
		}
		return false
	})
	return out
}

func linkPriorityRank(uri string) int {
	lower := strings.ToLower(uri)
	if decoded, err := url.QueryUnescape(lower); err == nil {
		lower = decoded
	}
	if strings.HasPrefix(lower, "vless://") {
		if strings.Contains(lower, "h2flow") {
			return 1
		}
		if strings.Contains(lower, "xtls-rprx-vision") || strings.Contains(lower, "vision") {
			return 2
		}
		return 4
	}
	if strings.HasPrefix(lower, "hy2://") || strings.HasPrefix(lower, "hysteria2://") {
		return 3
	}
	if strings.HasPrefix(lower, "wg://") || strings.HasPrefix(lower, "wireguard://") {
		return 5
	}
	return 6
}

func sortSubLinksByPriority(links []string) []string {
	out := slices.Clone(links)
	sort.SliceStable(out, func(i, j int) bool {
		return linkPriorityRank(out[i]) < linkPriorityRank(out[j])
	})
	return out
}

func isRoscomvpnManagedClashRules(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "roscomvpn-routing") || strings.Contains(lower, "/roscomvpn/mihomo-")
}

func isRoscomvpnRoutingJSON(obj map[string]any) bool {
	if name, ok := obj["Name"].(string); ok && strings.Contains(strings.ToLower(name), "roscomvpn") {
		return true
	}
	for _, key := range []string{"Geoipurl", "Geositeurl"} {
		val, ok := obj[key].(string)
		if !ok {
			continue
		}
		vLower := strings.ToLower(val)
		if strings.Contains(vLower, "/roscomvpn/") || strings.Contains(vLower, "hydraponique/roscomvpn") {
			return true
		}
	}
	return false
}

func isRoscomvpnManagedRoutingValue(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "roscomvpn-routing") || strings.Contains(lower, "/roscomvpn/") {
		return true
	}
	payload := ""
	for _, prefix := range []string{"happ://routing/onadd/", "happ://routing/add/", "incy://routing/onadd/"} {
		if strings.HasPrefix(lower, prefix) {
			payload = trimmed[len(prefix):]
			break
		}
	}
	if payload == "" {
		return false
	}
	decoded, err := decodeRoutingBase64(payload)
	if err != nil {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal(decoded, &obj); err != nil {
		return false
	}
	return isRoscomvpnRoutingJSON(obj)
}
