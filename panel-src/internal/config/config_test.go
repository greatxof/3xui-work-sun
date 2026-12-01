package config

import (
	"os"
	"testing"
)

func TestGetPanelVersion(t *testing.T) {
	origCommit := buildCommit
	origDate := buildDate
	origVersion := Version
	t.Cleanup(func() {
		buildCommit = origCommit
		buildDate = origDate
		Version = origVersion
	})

	buildCommit = ""
	buildDate = ""
	Version = "dev"
	if got := GetPanelVersion(); got != "dev" {
		t.Fatalf("default build: GetPanelVersion = %q, want %q", got, "dev")
	}

	Version = "   "
	if got := GetBaseVersion(); got != "dev" {
		t.Fatalf("blank Version: GetBaseVersion = %q, want %q", got, "dev")
	}

	Version = "v1.2.0"
	if got := GetPanelVersion(); got != "v1.2.0" {
		t.Fatalf("tagged build: GetPanelVersion = %q, want %q", got, "v1.2.0")
	}

	Version = "v1.3.0"
	buildCommit = "1d1128cf945c"
	buildDate = "2026-12-01T00:00:00Z"
	if IsDevBuild() {
		t.Fatalf("tagged build with buildCommit: IsDevBuild = true, want false")
	}
	if got := GetPanelVersion(); got != "v1.3.0" {
		t.Fatalf("tagged build with buildCommit: GetPanelVersion = %q, want %q", got, "v1.3.0")
	}
	if GetBuildCommit() != "1d1128cf945c" || GetBuildDate() != "2026-12-01T00:00:00Z" {
		t.Fatalf("unexpected build metadata: commit=%q date=%q", GetBuildCommit(), GetBuildDate())
	}

	buildCommit = ""
	buildDate = ""
	Version = "v1.2.0-3-gabcdef0"
	if got := GetPanelVersion(); got != "v1.2.0-3-gabcdef0" {
		t.Fatalf("described build: GetPanelVersion = %q, want %q", got, "v1.2.0-3-gabcdef0")
	}

	Version = "dev"
	buildCommit = "1d1128cf"
	if !IsDevBuild() {
		t.Fatalf("dev build: IsDevBuild = false, want true")
	}
	if got := GetPanelVersion(); got != "dev+1d1128cf" {
		t.Fatalf("dev build: GetPanelVersion = %q, want %q", got, "dev+1d1128cf")
	}

	buildCommit = "1d1128cf945c4615efa05cf41ba7fa766e2ee428"
	if got := GetPanelVersion(); got != "dev+1d1128cf" {
		t.Fatalf("dev build (full sha): GetPanelVersion = %q, want %q", got, "dev+1d1128cf")
	}
}

func TestGetPortOverride(t *testing.T) {
	tests := []struct {
		name       string
		value      string
		set        bool
		wantPort   int
		configured bool
		wantErr    bool
	}{
		{name: "unset"},
		{name: "empty", value: "", set: true},
		{name: "whitespace", value: "   ", set: true},
		{name: "minimum", value: "1", set: true, wantPort: 1, configured: true},
		{name: "default panel port", value: "2053", set: true, wantPort: 2053, configured: true},
		{name: "surrounding whitespace", value: " 8080 ", set: true, wantPort: 8080, configured: true},
		{name: "maximum", value: "65535", set: true, wantPort: 65535, configured: true},
		{name: "zero", value: "0", set: true, configured: true, wantErr: true},
		{name: "above maximum", value: "65536", set: true, configured: true, wantErr: true},
		{name: "negative", value: "-1", set: true, configured: true, wantErr: true},
		{name: "non-numeric", value: "abc", set: true, configured: true, wantErr: true},
		{name: "decimal", value: "8080.0", set: true, configured: true, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.set {
				t.Setenv("XUI_PORT", tt.value)
			} else {
				original, existed := os.LookupEnv("XUI_PORT")
				if err := os.Unsetenv("XUI_PORT"); err != nil {
					t.Fatalf("unset XUI_PORT: %v", err)
				}
				t.Cleanup(func() {
					if existed {
						_ = os.Setenv("XUI_PORT", original)
					} else {
						_ = os.Unsetenv("XUI_PORT")
					}
				})
			}

			port, configured, err := GetPortOverride()
			if port != tt.wantPort {
				t.Errorf("port = %d, want %d", port, tt.wantPort)
			}
			if configured != tt.configured {
				t.Errorf("configured = %t, want %t", configured, tt.configured)
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}
