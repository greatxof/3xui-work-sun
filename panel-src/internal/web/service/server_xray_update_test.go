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
}
