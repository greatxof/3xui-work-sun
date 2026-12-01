package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestVersionLdflagsInjection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping binary build test in short mode")
	}

	outName := "x-ui-version-test"
	if runtime.GOOS == "windows" {
		outName += ".exe"
	}
	outPath := filepath.Join(t.TempDir(), outName)

	ldflags := strings.Join([]string{
		"-s -w",
		"-X github.com/mhsanaei/3x-ui/v3/internal/config.Version=v1.3.0",
		"-X github.com/mhsanaei/3x-ui/v3/internal/config.buildCommit=abcdef123456",
		"-X github.com/mhsanaei/3x-ui/v3/internal/config.buildDate=2026-12-01T00:00:00Z",
	}, " ")

	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", outPath, ".")
	buildCmd.Env = append(buildCmd.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	verCmd := exec.Command(outPath, "-v")
	out, err := verCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s -v failed: %v\n%s", outPath, err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if got != "v1.3.0" {
		t.Fatalf("injected version = %q, want %q", got, "v1.3.0")
	}
	if strings.HasPrefix(got, "dev+") {
		t.Fatalf("version must not fall back to dev+: %q", got)
	}
}
