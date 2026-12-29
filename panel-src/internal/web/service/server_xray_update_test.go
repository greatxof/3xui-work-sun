package service

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildTestXrayZip(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	member := "xray"
	if runtime.GOOS == "windows" {
		member = "xray.exe"
	}
	f, err := zw.Create(member)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := f.Write(payload); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestResolveXrayRepo(t *testing.T) {
	t.Setenv("XUI_XRAY_REPO", "")
	t.Setenv("XUI_XRAY_STATE_FILE", filepath.Join(t.TempDir(), "missing-state.json"))
	if got := ResolveXrayRepo(); got != DefaultXrayForkRepo {
		t.Fatalf("default repo = %q, want %q", got, DefaultXrayForkRepo)
	}

	statePath := filepath.Join(t.TempDir(), "xray-core-state.json")
	stateBody, _ := json.Marshal(xrayCoreState{Repo: "custom-org/Xray-fork", Tag: "v26.11.1-1424"})
	if err := os.WriteFile(statePath, stateBody, 0o600); err != nil {
		t.Fatalf("write state file: %v", err)
	}
	t.Setenv("XUI_XRAY_STATE_FILE", statePath)
	if got := ResolveXrayRepo(); got != "custom-org/Xray-fork" {
		t.Fatalf("state file repo = %q, want %q", got, "custom-org/Xray-fork")
	}

	t.Setenv("XUI_XRAY_REPO", "invalid slug with spaces")
	if got := ResolveXrayRepo(); got != "custom-org/Xray-fork" {
		t.Fatalf("invalid env slug should be ignored, got %q", got)
	}

	t.Setenv("XUI_XRAY_REPO", "another-owner/Xray-core")
	if got := ResolveXrayRepo(); got != "another-owner/Xray-core" {
		t.Fatalf("env override repo = %q, want %q", got, "another-owner/Xray-core")
	}
}

func TestParseAndCompareXrayTags(t *testing.T) {
	maj, min, pat, bld, ok := parseXrayReleaseTag("v26.11.10-1249")
	if !ok || maj != 26 || min != 11 || pat != 10 || bld != 1249 {
		t.Fatalf("unexpected parse result: %d.%d.%d-%d ok=%v", maj, min, pat, bld, ok)
	}
	if isSupportedXrayTag("v26.6.26") {
		t.Fatal("expected v26.6.26 to be below minimum supported version")
	}
	if !isSupportedXrayTag("v26.11.1-1424") {
		t.Fatal("expected fork tag v26.11.1-1424 to be supported")
	}
	if !isNewerXrayVersion("v26.11.10-1249", "v26.11.1-1424") {
		t.Fatal("expected v26.11.10-1249 to be newer than v26.11.1-1424")
	}
	if !isNewerXrayVersion("v26.11.10-1250", "v26.11.10-1249") {
		t.Fatal("expected higher fork build suffix to be considered newer")
	}
	if isNewerXrayVersion("v26.11.10-1249", "v26.11.10-1249") {
		t.Fatal("same version should not report update available")
	}
}

func TestGetXrayVersionsFromMockGitHub(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/Jolymmiles/Xray-core/releases" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, `[
			{"tag_name": "v26.11.10-1249", "prerelease": false},
			{"tag_name": "v26.11.11-1", "prerelease": true},
			{"tag_name": "v26.11.1-1424", "prerelease": false},
			{"tag_name": "v26.5.0", "prerelease": false}
		]`)
	}))
	defer srv.Close()

	versions, err := getXrayVersionsFrom(srv.Client(), srv.URL, "Jolymmiles/Xray-core")
	if err != nil {
		t.Fatalf("getXrayVersionsFrom error: %v", err)
	}
	want := []string{"v26.11.10-1249", "v26.11.1-1424"}
	if strings.Join(versions, ",") != strings.Join(want, ",") {
		t.Fatalf("versions = %v, want %v", versions, want)
	}
}

func TestBuildXrayUpdateInfoWithStateDigest(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "xray")
	binBytes := []byte("fake-xray-26.11.1")
	if err := os.WriteFile(binPath, binBytes, 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	sum := sha256.Sum256(binBytes)
	statePath := filepath.Join(tmp, "xray-core-state.json")
	stateData, _ := json.Marshal(xrayCoreState{
		Repo:   DefaultXrayForkRepo,
		Tag:    "v26.11.1-1424",
		SHA256: hex.EncodeToString(sum[:]),
	})
	if err := os.WriteFile(statePath, stateData, 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}

	info := buildXrayUpdateInfo(DefaultXrayForkRepo, "26.11.1", binPath, statePath, []string{"v26.11.10-1249", "v26.11.1-1424"})
	if info.CurrentVersion != "v26.11.1-1424" {
		t.Fatalf("CurrentVersion = %q, want v26.11.1-1424", info.CurrentVersion)
	}
	if !info.UpdateAvailable || info.LatestVersion != "v26.11.10-1249" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestUpdateXrayWithDepsChecksumMismatchAndRollback(t *testing.T) {
	newPayload := []byte("new-xray-binary-v26.11.10")
	zipBytes := buildTestXrayZip(t, newPayload)
	sum := sha256.Sum256(zipBytes)
	goodDigest := fmt.Sprintf("SHA2-256= %s\n", hex.EncodeToString(sum[:]))
	badDigest := fmt.Sprintf("SHA2-256= %s\n", strings.Repeat("0", 64))

	archiveName := xrayReleaseArchiveName()
	tag := "v26.11.10-1249"
	serveBadDigest := true

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Jolymmiles/Xray-core/releases":
			_, _ = fmt.Fprintf(w, `[{"tag_name": %q, "prerelease": false}]`, tag)
		case fmt.Sprintf("/Jolymmiles/Xray-core/releases/download/%s/%s", tag, archiveName):
			_, _ = w.Write(zipBytes)
		case fmt.Sprintf("/Jolymmiles/Xray-core/releases/download/%s/%s.dgst", tag, archiveName):
			if serveBadDigest {
				_, _ = w.Write([]byte(badDigest))
			} else {
				_, _ = w.Write([]byte(goodDigest))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := &ServerService{}
	tmp := t.TempDir()
	targetBin := filepath.Join(tmp, "bin", "xray-linux-amd64")
	if runtime.GOOS == "windows" {
		targetBin = filepath.Join(tmp, "bin", "xray-windows-amd64.exe")
	}
	if err := os.MkdirAll(filepath.Dir(targetBin), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	origPayload := []byte("original-working-xray")
	if err := os.WriteFile(targetBin, origPayload, 0o600); err != nil {
		t.Fatalf("write orig binary: %v", err)
	}
	statePath := filepath.Join(tmp, "state", "xray-core-state.json")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}

	baseDeps := xrayUpdateDeps{
		repo:         DefaultXrayForkRepo,
		apiBase:      srv.URL,
		downloadBase: srv.URL,
		httpClient:   srv.Client(),
		targetBinary: targetBin,
		stateFile:    statePath,
		testBinaryFn: func(binPath, cfgPath, assetDir string) error { return nil },
		stopFn:       func() error { return nil },
		restartFn:    func() error { return nil },
		isRunningFn:  func() bool { return true },
	}

	// 1. Checksum mismatch must abort before touching target binary.
	if err := svc.updateXrayWithDeps(tag, baseDeps); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}

	serveBadDigest = false

	// 2. Preflight -test failure must abort without calling stop/restart or overwriting binary.
	preflightDeps := baseDeps
	stopped := false
	preflightDeps.stopFn = func() error {
		stopped = true
		return nil
	}
	preflightDeps.testBinaryFn = func(binPath, cfgPath, assetDir string) error {
		return fmt.Errorf("bad config check")
	}
	if err := svc.updateXrayWithDeps(tag, preflightDeps); err == nil || !strings.Contains(err.Error(), "bad config check") {
		t.Fatalf("expected preflight failure, got %v", err)
	}
	if stopped {
		t.Fatal("stopFn should not run when preflight fails")
	}

	// 3. Restart failure must automatically restore original binary bytes.
	rollbackDeps := baseDeps
	attempts := 0
	rollbackDeps.restartFn = func() error {
		attempts++
		if attempts == 1 {
			return fmt.Errorf("xray failed to bind")
		}
		return nil
	}
	if err := svc.updateXrayWithDeps(tag, rollbackDeps); err == nil || !strings.Contains(err.Error(), "automatically rolled back") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	afterRollback, err := os.ReadFile(targetBin)
	if err != nil {
		t.Fatalf("read after rollback: %v", err)
	}
	if !bytes.Equal(afterRollback, origPayload) {
		t.Fatalf("rollback binary = %q, want %q", afterRollback, origPayload)
	}

	// 4. Happy path replaces binary and records state.
	if err := svc.updateXrayWithDeps(tag, baseDeps); err != nil {
		t.Fatalf("unexpected update error: %v", err)
	}
	updated, err := os.ReadFile(targetBin)
	if err != nil {
		t.Fatalf("read updated binary: %v", err)
	}
	if !bytes.Equal(updated, newPayload) {
		t.Fatalf("updated binary = %q, want %q", updated, newPayload)
	}
	st := readXrayCoreState(statePath)
	if st == nil || st.Tag != tag || st.Repo != DefaultXrayForkRepo {
		t.Fatalf("unexpected persisted state: %+v", st)
	}
	if _, err := os.Stat(integritySidecarPath(statePath)); err != nil {
		t.Fatalf("expected integrity sidecar after update: %v", err)
	}
}

func assertVerifiedStateAndSidecar(t *testing.T, statePath string) map[string]any {
	t.Helper()
	rawMain, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if !bytes.HasSuffix(rawMain, []byte("\n")) {
		t.Fatal("expected trailing newline in state file")
	}

	sidecarPath := integritySidecarPath(statePath)
	rawSidecar, err := os.ReadFile(sidecarPath)
	if err != nil {
		t.Fatalf("read sidecar file: %v", err)
	}
	if !bytes.HasSuffix(rawSidecar, []byte("\n")) {
		t.Fatal("expected trailing newline in sidecar file")
	}

	if runtime.GOOS != "windows" {
		for _, p := range []string{statePath, sidecarPath} {
			fi, statErr := os.Stat(p)
			if statErr != nil {
				t.Fatalf("stat %s: %v", p, statErr)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s mode = %04o, want 0600", p, perm)
			}
		}
	}

	var sidecar integritySidecarPayload
	if err := json.Unmarshal(rawSidecar, &sidecar); err != nil {
		t.Fatalf("unmarshal sidecar: %v", err)
	}
	mainSum := sha256.Sum256(rawMain)
	wantMainHex := hex.EncodeToString(mainSum[:])
	if sidecar.Schema != 1 || sidecar.Target != filepath.Base(statePath) || sidecar.SHA256 != wantMainHex || sidecar.Size != len(rawMain) || sidecar.WrittenAtUTC == "" {
		t.Fatalf("invalid sidecar payload: %+v (want sha=%s size=%d)", sidecar, wantMainHex, len(rawMain))
	}

	dec := json.NewDecoder(bytes.NewReader(rawMain))
	dec.UseNumber()
	var parsed map[string]any
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("decode state map: %v", err)
	}
	meta, ok := parsed["_integrity"].(map[string]any)
	if !ok {
		t.Fatalf("missing _integrity object in state file: %+v", parsed)
	}
	wantCanon, err := canonicalJSONDigest(parsed)
	if err != nil {
		t.Fatalf("canonicalJSONDigest: %v", err)
	}
	if gotSHA, _ := meta["sha256"].(string); gotSHA != wantCanon {
		t.Fatalf("_integrity.sha256 = %q, want %q", gotSHA, wantCanon)
	}
	if gotWritten, _ := meta["written_at_utc"].(string); gotWritten == "" {
		t.Fatal("missing _integrity.written_at_utc")
	}

	// Ensure no leftover temporary files remain in the directory.
	entries, err := os.ReadDir(filepath.Dir(statePath))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") || strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("found leftover temp file: %s", entry.Name())
		}
	}
	return parsed
}

func TestPersistXrayCoreStateIntegrityAndOverwrite(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "xray-linux-amd64")
	bin1 := []byte("xray-binary-v26.11.1")
	if err := os.WriteFile(binPath, bin1, 0o700); err != nil {
		t.Fatalf("write bin1: %v", err)
	}
	statePath := filepath.Join(tmp, "xray-core-state.json")

	// Seed an existing state file in xray_core_manager.py schema plus a stale sidecar
	// (reproduces the production upgrade mismatch scenario).
	seed := map[string]any{
		"schemaVersion": 1,
		"activeProfile": "jolymmiles-h2flow",
		"repo":          DefaultXrayForkRepo,
		"tag":           "v26.11.1-1424",
		"version":       "26.11.1-1424",
		"arch":          "amd64",
		"binaryPath":    binPath,
		"configPath":    filepath.Join(tmp, "config.json"),
		"service":       "3xui-work-sun.service",
		"dgstVerified":  true,
		"features":      map[string]any{"h2Flow": true},
		"previous": map[string]any{
			"profile": "upstream",
			"version": "26.11.9",
		},
		"history": []any{
			map[string]any{"action": "switch", "note": "обновление-тест"},
		},
	}
	if err := writeVerifiedJSONFile(statePath, seed, 0o600); err != nil {
		t.Fatalf("seed writeVerifiedJSONFile: %v", err)
	}
	// Corrupt sidecar with an old digest/size to simulate pre-fix mismatch.
	staleSidecar := `{"schema":1,"sha256":"` + strings.Repeat("a", 64) + `","size":1472,"target":"xray-core-state.json","written_at_utc":"2026-12-22T14:45:16Z"}` + "\n"
	if err := os.WriteFile(integritySidecarPath(statePath), []byte(staleSidecar), 0o600); err != nil {
		t.Fatalf("write stale sidecar: %v", err)
	}

	// Simulate panel web UI updating Xray to a newer build.
	bin2 := []byte("xray-binary-v26.11.10-1249")
	if err := os.WriteFile(binPath, bin2, 0o700); err != nil {
		t.Fatalf("write bin2: %v", err)
	}
	if err := persistXrayCoreState(statePath, DefaultXrayForkRepo, "v26.11.10-1249", binPath); err != nil {
		t.Fatalf("persistXrayCoreState: %v", err)
	}

	parsed := assertVerifiedStateAndSidecar(t, statePath)
	if parsed["tag"] != "v26.11.10-1249" || parsed["version"] != "26.11.10-1249" {
		t.Fatalf("unexpected updated tag/version: %+v", parsed)
	}
	if parsed["arch"] != "amd64" || parsed["service"] != "3xui-work-sun.service" {
		t.Fatalf("existing xray_core_manager metadata was clobbered: %+v", parsed)
	}
	if _, ok := parsed["previous"].(map[string]any); !ok {
		t.Fatalf("previous rollback metadata was clobbered: %+v", parsed)
	}
	if _, ok := parsed["history"].([]any); !ok {
		t.Fatalf("history metadata was clobbered: %+v", parsed)
	}

	// Symlink sidecar must be refused fail-closed without mutating state.
	if runtime.GOOS != "windows" {
		symDir := t.TempDir()
		symState := filepath.Join(symDir, "xray-core-state.json")
		dummyTarget := filepath.Join(symDir, "other.json")
		_ = os.WriteFile(dummyTarget, []byte("{}\n"), 0o600)
		if err := os.Symlink(dummyTarget, integritySidecarPath(symState)); err == nil {
			if err := persistXrayCoreState(symState, DefaultXrayForkRepo, "v26.11.10-1249", binPath); err == nil {
				t.Fatal("expected symlink sidecar to be refused")
			}
		}
	}
}

func TestPersistXrayCoreStateGoPythonCrossVerify(t *testing.T) {
	pythonBin := ""
	for _, candidate := range []string{"python3", "python"} {
		if p, err := exec.LookPath(candidate); err == nil {
			pythonBin = p
			break
		}
	}
	if pythonBin == "" {
		t.Skip("python interpreter not available for Go<->Python cross-verification")
	}

	releaseDir, err := filepath.Abs(filepath.Join("..", "..", "..", "..", "release"))
	if err != nil {
		t.Fatalf("resolve release dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(releaseDir, "recovery_journal.py")); err != nil {
		t.Skipf("release/recovery_journal.py not found at %s: %v", releaseDir, err)
	}

	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "xray-linux-amd64")
	if err := os.WriteFile(binPath, []byte("fake-xray-cross-verify"), 0o700); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	statePath := filepath.Join(tmp, "xray-core-state.json")

	// Pre-populate with existing metadata including non-ASCII text to exercise
	// canonical JSON escaping parity between Go and Python json.dumps().
	seed := map[string]any{
		"schemaVersion": 1,
		"activeProfile": "jolymmiles-h2flow",
		"arch":          "amd64",
		"service":       "3xui-work-sun.service",
		"features":      map[string]any{"h2Flow": true},
		"history": []any{
			map[string]any{"action": "switch", "note": "проверка-кириллицы-🚀"},
		},
	}
	if err := writeVerifiedJSONFile(statePath, seed, 0o600); err != nil {
		t.Fatalf("seed writeVerifiedJSONFile: %v", err)
	}
	if err := persistXrayCoreState(statePath, DefaultXrayForkRepo, "v26.11.10-1249", binPath); err != nil {
		t.Fatalf("persistXrayCoreState: %v", err)
	}

	pyScript := `
import os, sys
from pathlib import Path

release_dir, state_path, bin_path = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, release_dir)
import recovery_journal
import xray_core_manager

verified = recovery_journal.read_verified_json(
    Path(state_path),
    require_private=(os.name == 'posix'),
    require_integrity=True,
)
assert verified['activeProfile'] == 'jolymmiles-h2flow', verified
assert verified['tag'] == 'v26.11.10-1249', verified
assert verified['arch'] == 'amd64', verified

class _FakeCompleted:
    def __init__(self, stdout=''):
        self.stdout = stdout
        self.stderr = ''
        self.returncode = 0

def _fake_runner(cmd):
    if len(cmd) >= 2 and cmd[1] == 'version':
        return _FakeCompleted('Xray 26.11.10-1249 (Jolymmiles)\n')
    return _FakeCompleted('')

status = xray_core_manager.get_active_core_status(
    bin_path=Path(bin_path),
    config_path=Path(bin_path).parent / 'config.json',
    service='3xui-work-sun.service',
    state_file=Path(state_path),
    run_cmd_fn=_fake_runner,
)
assert status['activeProfile'] == 'jolymmiles-h2flow', status
assert status['state']['tag'] == 'v26.11.10-1249', status
print('GO_PYTHON_CROSS_VERIFY_OK')
`
	cmd := exec.Command(pythonBin, "-c", pyScript, releaseDir, statePath, binPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Python cross-verification failed: %v\nOutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "GO_PYTHON_CROSS_VERIFY_OK") {
		t.Fatalf("unexpected cross-verify output: %s", string(out))
	}
}
