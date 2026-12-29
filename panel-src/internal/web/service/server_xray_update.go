package service

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/config"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

const (
	DefaultXrayForkRepo      = "Jolymmiles/Xray-core"
	defaultXrayCoreStateFile = "/var/lib/3xui-work-sun/xray-core-state.json"
	githubAPIBase            = "https://api.github.com"
	githubDownloadBase       = "https://github.com"
	xrayVersionsCacheTTL     = 15 * time.Minute

	maxXrayArchiveBytes = 200 << 20
	maxXrayBinaryBytes  = 200 << 20
	maxXrayDigestBytes  = 64 << 10
)

var validRepoSlugRegex = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

type cachedXrayVersions struct {
	repo      string
	versions  []string
	fetchedAt time.Time
}

// XrayUpdateInfo describes the installed Xray core vs latest available fork release.
type XrayUpdateInfo struct {
	Repo            string   `json:"repo"`
	CurrentVersion  string   `json:"currentVersion"`
	LatestVersion   string   `json:"latestVersion"`
	UpdateAvailable bool     `json:"updateAvailable"`
	Versions        []string `json:"versions"`
}

type xrayCoreState struct {
	SchemaVersion int    `json:"schemaVersion,omitempty"`
	ActiveProfile string `json:"activeProfile,omitempty"`
	Repo          string `json:"repo"`
	Tag           string `json:"tag"`
	Version       string `json:"version,omitempty"`
	SHA256        string `json:"sha256"`
	UpdatedAtUTC  string `json:"updatedAtUtc,omitempty"`
}

type xrayUpdateDeps struct {
	repo           string
	apiBase        string
	downloadBase   string
	httpClient     *http.Client
	targetBinary   string
	configPath     string
	assetDir       string
	currentVersion string
	stateFile      string
	testBinaryFn   func(binPath, cfgPath, assetDir string) error
	stopFn         func() error
	restartFn      func() error
	isRunningFn    func() bool
}

func xrayCoreStatePath() string {
	if p := strings.TrimSpace(os.Getenv("XUI_XRAY_STATE_FILE")); p != "" {
		return p
	}
	return defaultXrayCoreStateFile
}

func readXrayCoreState(statePath string) *xrayCoreState {
	if statePath == "" {
		return nil
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		return nil
	}
	var st xrayCoreState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil
	}
	return &st
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ResolveXrayRepo returns the GitHub owner/repo used for Xray release checks and downloads.
func ResolveXrayRepo() string {
	if envRepo := strings.TrimSpace(os.Getenv("XUI_XRAY_REPO")); validRepoSlugRegex.MatchString(envRepo) {
		return envRepo
	}
	if st := readXrayCoreState(xrayCoreStatePath()); st != nil && validRepoSlugRegex.MatchString(strings.TrimSpace(st.Repo)) {
		return strings.TrimSpace(st.Repo)
	}
	return DefaultXrayForkRepo
}

func parseXrayReleaseTag(tag string) (major, minor, patch, build int, ok bool) {
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(tag), "v"), "V")
	if clean == "" {
		return 0, 0, 0, 0, false
	}
	base, buildPart, hasBuild := strings.Cut(clean, "-")
	if hasBuild {
		b, err := strconv.Atoi(buildPart)
		if err != nil || b < 0 {
			return 0, 0, 0, 0, false
		}
		build = b
	}
	parts := strings.Split(base, ".")
	if len(parts) != 3 {
		return 0, 0, 0, 0, false
	}
	nums := make([]int, 3)
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return 0, 0, 0, 0, false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], build, true
}

func isSupportedXrayTag(tag string) bool {
	major, minor, patch, _, ok := parseXrayReleaseTag(tag)
	if !ok {
		return false
	}
	return major > 26 || (major == 26 && minor > 6) || (major == 26 && minor == 6 && patch >= 27)
}

func isNewerXrayVersion(latest, current string) bool {
	lMaj, lMin, lPat, lBld, okL := parseXrayReleaseTag(latest)
	cMaj, cMin, cPat, cBld, okC := parseXrayReleaseTag(current)
	if !okL || !okC {
		normL := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(latest), "v"), "V")
		normC := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(current), "v"), "V")
		return normL != "" && normC != "" && normL != normC
	}
	if lMaj != cMaj {
		return lMaj > cMaj
	}
	if lMin != cMin {
		return lMin > cMin
	}
	if lPat != cPat {
		return lPat > cPat
	}
	return cBld > 0 && lBld > cBld
}

func xrayReleaseArchiveName() string {
	osName := runtime.GOOS
	arch := runtime.GOARCH
	switch osName {
	case "darwin":
		osName = "macos"
	case "windows":
		osName = "windows"
	}
	switch arch {
	case "amd64":
		arch = "64"
	case "arm64":
		arch = "arm64-v8a"
	case "armv7":
		arch = "arm32-v7a"
	case "armv6":
		arch = "arm32-v6"
	case "armv5":
		arch = "arm32-v5"
	case "386":
		arch = "32"
	case "s390x":
		arch = "s390x"
	}
	return fmt.Sprintf("Xray-%s-%s.zip", osName, arch)
}

// GetXrayVersionsCached wraps GetXrayVersions with a TTL cache.
func (s *ServerService) GetXrayVersionsCached() ([]string, error) {
	repo := ResolveXrayRepo()
	s.versionsCacheMu.Lock()
	cache := s.versionsCache
	s.versionsCacheMu.Unlock()
	if cache != nil && cache.repo == repo && time.Since(cache.fetchedAt) <= xrayVersionsCacheTTL {
		return cache.versions, nil
	}
	versions, err := s.GetXrayVersions()
	if err != nil {
		if cache != nil && cache.repo == repo {
			logger.Warning("GetXrayVersionsCached: serving stale list:", err)
			return cache.versions, nil
		}
		return nil, err
	}
	s.versionsCacheMu.Lock()
	s.versionsCache = &cachedXrayVersions{repo: repo, versions: versions, fetchedAt: time.Now()}
	s.versionsCacheMu.Unlock()
	return versions, nil
}

// GetXrayVersions fetches supported release tags from the active Xray fork repository.
func (s *ServerService) GetXrayVersions() ([]string, error) {
	client := s.settingService.NewProxiedHTTPClient(10 * time.Second)
	return getXrayVersionsFrom(client, githubAPIBase, ResolveXrayRepo())
}

func getXrayVersionsFrom(client *http.Client, apiBase, repo string) ([]string, error) {
	if !validRepoSlugRegex.MatchString(repo) {
		return nil, fmt.Errorf("invalid Xray repository slug %q", repo)
	}
	releasesURL := fmt.Sprintf("%s/repos/%s/releases", strings.TrimRight(apiBase, "/"), repo)
	req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, releasesURL, nil)
	if reqErr != nil {
		return nil, reqErr
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "3xui-work-sun")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var errorResponse struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(bodyBytes, &errorResponse) == nil && errorResponse.Message != "" {
			return nil, fmt.Errorf("GitHub API error: %s", errorResponse.Message)
		}
		return nil, fmt.Errorf("GitHub API returned status %d: %s", resp.StatusCode, resp.Status)
	}

	var releases []Release
	if err := json.Unmarshal(bodyBytes, &releases); err != nil {
		return nil, err
	}

	var versions []string
	for _, release := range releases {
		if release.Prerelease {
			continue
		}
		if isSupportedXrayTag(release.TagName) {
			versions = append(versions, release.TagName)
		}
	}
	return versions, nil
}

func resolveCurrentXrayDisplayVersion(runtimeVersion, binPath, statePath string) string {
	current := strings.TrimSpace(runtimeVersion)
	st := readXrayCoreState(statePath)
	if st != nil && strings.TrimSpace(st.Tag) != "" && strings.TrimSpace(st.SHA256) != "" && binPath != "" {
		if actualSHA, err := fileSHA256Hex(binPath); err == nil && strings.EqualFold(actualSHA, st.SHA256) {
			return strings.TrimSpace(st.Tag)
		}
	}
	if current == "" || current == "Unknown" {
		if st != nil && strings.TrimSpace(st.Tag) != "" {
			return strings.TrimSpace(st.Tag)
		}
	}
	return current
}

// GetXrayUpdateInfo returns the active fork repo, current/latest versions, and update flag.
func (s *ServerService) GetXrayUpdateInfo() (*XrayUpdateInfo, error) {
	deps := s.defaultXrayUpdateDeps()
	versions, err := s.GetXrayVersionsCached()
	if err != nil {
		return nil, err
	}
	return buildXrayUpdateInfo(deps.repo, deps.currentVersion, deps.targetBinary, deps.stateFile, versions), nil
}

func buildXrayUpdateInfo(repo, runtimeVersion, binPath, statePath string, versions []string) *XrayUpdateInfo {
	current := resolveCurrentXrayDisplayVersion(runtimeVersion, binPath, statePath)
	latest := ""
	if len(versions) > 0 {
		latest = versions[0]
	}
	return &XrayUpdateInfo{
		Repo:            repo,
		CurrentVersion:  current,
		LatestVersion:   latest,
		UpdateAvailable: latest != "" && isNewerXrayVersion(latest, current),
		Versions:        versions,
	}
}

func defaultXrayTargetBinary() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(config.GetBinFolderPath(), "xray-windows-amd64.exe")
	}
	return xray.GetBinaryPath()
}

func defaultTestXrayBinary(binPath, cfgPath, assetDir string) error {
	if cfgPath == "" {
		return nil
	}
	if _, err := os.Stat(cfgPath); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "run", "-test", "-c", cfgPath)
	if assetDir != "" {
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+assetDir)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("xray preflight -test failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *ServerService) defaultXrayUpdateDeps() xrayUpdateDeps {
	return xrayUpdateDeps{
		repo:           ResolveXrayRepo(),
		apiBase:        githubAPIBase,
		downloadBase:   githubDownloadBase,
		httpClient:     s.settingService.NewProxiedHTTPClient(60 * time.Second),
		targetBinary:   defaultXrayTargetBinary(),
		configPath:     xray.GetConfigPath(),
		assetDir:       config.GetBinFolderPath(),
		currentVersion: s.xrayService.GetXrayVersion(),
		stateFile:      xrayCoreStatePath(),
		testBinaryFn:   defaultTestXrayBinary,
		stopFn:         s.StopXrayService,
		restartFn:      func() error { return s.xrayService.RestartXray(true) },
		isRunningFn:    s.xrayService.IsXrayRunning,
	}
}

func (s *ServerService) downloadXRay(version string) (string, error) {
	deps := s.defaultXrayUpdateDeps()
	return s.downloadXRayWithDeps(version, deps)
}

func (s *ServerService) downloadXRayWithDeps(version string, deps xrayUpdateDeps) (string, error) {
	if !validRepoSlugRegex.MatchString(deps.repo) {
		return "", fmt.Errorf("invalid Xray repository slug %q", deps.repo)
	}
	fileName := xrayReleaseArchiveName()
	archiveURL := fmt.Sprintf("%s/%s/releases/download/%s/%s",
		strings.TrimRight(deps.downloadBase, "/"), deps.repo, version, fileName)
	client := deps.httpClient
	req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, archiveURL, nil)
	if reqErr != nil {
		return "", reqErr
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download xray: unexpected HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxXrayArchiveBytes {
		return "", fmt.Errorf("download xray: archive exceeds %d bytes", maxXrayArchiveBytes)
	}

	file, err := os.CreateTemp("", "xray-*.zip")
	if err != nil {
		return "", err
	}
	path := file.Name()
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()

	n, err := io.Copy(file, io.LimitReader(resp.Body, maxXrayArchiveBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxXrayArchiveBytes {
		return "", fmt.Errorf("download xray: archive exceeds %d bytes", maxXrayArchiveBytes)
	}

	want, err := s.fetchXrayDigestSHA256(client, archiveURL+".dgst")
	if err != nil {
		return "", err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); !strings.EqualFold(got, want) {
		return "", fmt.Errorf("Xray update aborted: downloaded archive SHA-256 mismatch (expected %s, got %s)", want, got)
	}

	ok = true
	return path, nil
}

// fetchXrayDigestSHA256 downloads the .dgst sidecar and returns the SHA2-256 hex digest.
func (s *ServerService) fetchXrayDigestSHA256(client *http.Client, dgstURL string) (string, error) {
	req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, dgstURL, nil)
	if reqErr != nil {
		return "", fmt.Errorf("download xray checksum: %w", reqErr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download xray checksum: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download xray checksum: unexpected HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxXrayDigestBytes))
	if err != nil {
		return "", fmt.Errorf("download xray checksum: %w", err)
	}
	return parseXrayDigestSHA256(raw)
}

// parseXrayDigestSHA256 extracts the lowercase SHA256 hex from a .dgst sidecar.
func parseXrayDigestSHA256(dgst []byte) (string, error) {
	for line := range strings.SplitSeq(string(dgst), "\n") {
		trimmed := strings.TrimSpace(line)
		var rest string
		var ok bool
		if rest, ok = strings.CutPrefix(trimmed, "SHA2-256="); !ok {
			rest, ok = strings.CutPrefix(trimmed, "SHA256=")
		}
		if !ok {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(rest))
		if len(h) != 64 {
			return "", fmt.Errorf("xray checksum: malformed SHA2-256 entry in digest")
		}
		if _, err := hex.DecodeString(h); err != nil {
			return "", fmt.Errorf("xray checksum: invalid hex in SHA2-256 entry")
		}
		return h, nil
	}
	return "", fmt.Errorf("xray checksum: no SHA2-256 entry in digest")
}

func extractXrayFromZip(zipFileName, destPath string) error {
	zipFile, err := os.Open(zipFileName)
	if err != nil {
		return err
	}
	defer zipFile.Close()

	stat, err := zipFile.Stat()
	if err != nil {
		return err
	}
	reader, err := zip.NewReader(zipFile, stat.Size())
	if err != nil {
		return err
	}

	targetZipMember := "xray"
	if runtime.GOOS == "windows" {
		targetZipMember = "xray.exe"
	}

	var matched *zip.File
	for _, f := range reader.File {
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink entry in xray zip: %s", f.Name)
		}
		clean := filepath.ToSlash(filepath.Clean(f.Name))
		if strings.HasPrefix(clean, "../") || clean == ".." || filepath.IsAbs(f.Name) {
			return fmt.Errorf("unsafe zip entry path: %s", f.Name)
		}
		if filepath.Base(clean) == targetZipMember && !f.FileInfo().IsDir() {
			matched = f
			break
		}
	}
	if matched == nil {
		return fmt.Errorf("xray zip archive missing %s binary", targetZipMember)
	}

	rc, err := matched.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return err
	}
	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(rc, maxXrayBinaryBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(destPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return closeErr
	}
	if n <= 0 || n > maxXrayBinaryBytes {
		_ = os.Remove(destPath)
		return fmt.Errorf("unexpected xray binary size: %d bytes", n)
	}
	return os.Chmod(destPath, 0o700)
}

func copyBinaryFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".xray-copy-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	ok = true
	return nil
}

func readRawXrayCoreStateMap(statePath string) map[string]any {
	if statePath == "" {
		return nil
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil
	}
	return m
}

func persistXrayCoreState(statePath, repo, tag, binaryPath string) error {
	if statePath == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Dir(statePath)); err != nil {
		return err
	}
	binSHA, err := fileSHA256Hex(binaryPath)
	if err != nil {
		return err
	}
	payload := readRawXrayCoreStateMap(statePath)
	if payload == nil {
		payload = make(map[string]any, 8)
	}
	delete(payload, "_integrity")

	if _, ok := payload["schemaVersion"]; !ok {
		payload["schemaVersion"] = 1
	}
	activeProfile, _ := payload["activeProfile"].(string)
	if strings.TrimSpace(activeProfile) == "" {
		payload["activeProfile"] = "jolymmiles-h2flow"
	}
	payload["repo"] = repo
	payload["tag"] = tag
	payload["version"] = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(tag), "v"), "V")
	payload["sha256"] = binSHA
	if _, ok := payload["binaryPath"]; !ok && strings.TrimSpace(binaryPath) != "" {
		payload["binaryPath"] = binaryPath
	}
	payload["updatedAtUtc"] = time.Now().UTC().Format(time.RFC3339)

	return writeVerifiedJSONFile(statePath, payload, 0o600)
}

// UpdateXray safely updates Xray from the configured fork repo with SHA-256 verification,
// pre-flight config check, binary backup, and automatic rollback if restart fails.
func (s *ServerService) UpdateXray(version string) error {
	deps := s.defaultXrayUpdateDeps()
	return s.updateXrayWithDeps(version, deps)
}

func (s *ServerService) updateXrayWithDeps(version string, deps xrayUpdateDeps) error {
	versions, err := getXrayVersionsFrom(deps.httpClient, deps.apiBase, deps.repo)
	if err != nil {
		return err
	}
	if !slices.Contains(versions, version) {
		return fmt.Errorf("xray version %q is not in %s release list", version, deps.repo)
	}

	zipFileName, err := s.downloadXRayWithDeps(version, deps)
	if err != nil {
		return err
	}
	defer os.Remove(zipFileName)

	if err := os.MkdirAll(filepath.Dir(deps.targetBinary), 0o750); err != nil {
		return err
	}
	stagedFile, err := os.CreateTemp(filepath.Dir(deps.targetBinary), ".xray-stage-*")
	if err != nil {
		return err
	}
	stagedPath := stagedFile.Name()
	_ = stagedFile.Close()
	defer os.Remove(stagedPath)

	if err := extractXrayFromZip(zipFileName, stagedPath); err != nil {
		return err
	}
	if deps.testBinaryFn != nil {
		if err := deps.testBinaryFn(stagedPath, deps.configPath, deps.assetDir); err != nil {
			return err
		}
	}

	backupPath := fmt.Sprintf("%s.bak-%d", deps.targetBinary, time.Now().UnixNano())
	hasBackup := false
	if _, statErr := os.Stat(deps.targetBinary); statErr == nil {
		if err := copyBinaryFile(deps.targetBinary, backupPath, 0o700); err != nil {
			return fmt.Errorf("backup current xray binary: %w", err)
		}
		hasBackup = true
	}

	rollback := func(cause error) error {
		if !hasBackup {
			return cause
		}
		if rbCopyErr := copyBinaryFile(backupPath, deps.targetBinary, 0o700); rbCopyErr != nil {
			return fmt.Errorf("xray update failed (%w) AND rollback failed (%v); backup kept at %s", cause, rbCopyErr, backupPath)
		}
		if rbStartErr := deps.restartFn(); rbStartErr != nil {
			return fmt.Errorf("xray update failed (%w), restored backup binary but restart returned: %v", cause, rbStartErr)
		}
		_ = os.Remove(backupPath)
		return fmt.Errorf("xray update to %s failed (%w); automatically rolled back to previous binary", version, cause)
	}

	if deps.stopFn != nil {
		if stopErr := deps.stopFn(); stopErr != nil {
			logger.Warning("failed to stop xray before update:", stopErr)
		}
	}
	if runtime.GOOS == "windows" {
		_ = os.Remove(deps.targetBinary)
	}
	if err := os.Rename(stagedPath, deps.targetBinary); err != nil {
		return rollback(err)
	}
	if err := deps.restartFn(); err != nil {
		logger.Error("start updated xray failed, rolling back:", err)
		return rollback(err)
	}
	if deps.isRunningFn != nil && !deps.isRunningFn() {
		return rollback(fmt.Errorf("updated xray process did not enter running state"))
	}

	if hasBackup {
		_ = os.Remove(backupPath)
	}
	if err := persistXrayCoreState(deps.stateFile, deps.repo, version, deps.targetBinary); err != nil {
		logger.Warning("failed to persist xray core state:", err)
	}
	s.versionsCacheMu.Lock()
	s.versionsCache = nil
	s.versionsCacheMu.Unlock()
	return nil
}
