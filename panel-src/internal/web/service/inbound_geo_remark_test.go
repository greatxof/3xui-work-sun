package service

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestCountryCodeToFlag(t *testing.T) {
	if got := CountryCodeToFlag("de"); got != "🇩🇪" {
		t.Fatalf("CountryCodeToFlag(de) = %q, want 🇩🇪", got)
	}
	if got := CountryCodeToFlag("US"); got != "🇺🇸" {
		t.Fatalf("CountryCodeToFlag(US) = %q, want 🇺🇸", got)
	}
	for _, invalid := range []string{"", "D", "DEU", "12", "!!"} {
		if got := CountryCodeToFlag(invalid); got != "🌐" {
			t.Fatalf("CountryCodeToFlag(%q) = %q, want 🌐", invalid, got)
		}
	}
}

func TestDetectVPSCountryCodeFallbackAndEnv(t *testing.T) {
	t.Setenv("XUI_VPS_COUNTRY", "")

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()

	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"country":"nl"}`)
	}))
	defer goodSrv.Close()

	code := detectVPSCountryCodeWithClient(badSrv.Client(), []geoEndpoint{
		{url: badSrv.URL},
		{url: goodSrv.URL, isJSON: true},
	})
	if code != "NL" {
		t.Fatalf("detected country code = %q, want NL", code)
	}

	// All endpoints down -> safe empty string -> DetectVPSFlag returns 🌐
	emptyCode := detectVPSCountryCodeWithClient(badSrv.Client(), []geoEndpoint{{url: badSrv.URL}})
	if emptyCode != "" || CountryCodeToFlag(emptyCode) != "🌐" {
		t.Fatalf("expected fallback 🌐 on failure, got code=%q", emptyCode)
	}

	t.Setenv("XUI_VPS_COUNTRY", "DE")
	if got := DetectVPSFlag(); got != "🇩🇪" {
		t.Fatalf("DetectVPSFlag with XUI_VPS_COUNTRY=DE = %q, want 🇩🇪", got)
	}
}

func TestFormatInboundRemark(t *testing.T) {
	cases := []struct {
		name   string
		flag   string
		proto  model.Protocol
		stream string
		want   string
	}{
		{"vless reality", "🇩🇪", model.VLESS, `{"network":"tcp","security":"reality"}`, "🇩🇪 ⚡ VLESS REALITY"},
		{"vless xhttp", "🇩🇪", model.VLESS, `{"network":"xhttp","security":"none"}`, "🇩🇪 🚀 VLESS XHTTP"},
		{"vless xhttp reality", "🇩🇪", model.VLESS, `{"network":"xhttp","security":"reality"}`, "🇩🇪 🚀 VLESS XHTTP REALITY"},
		{"vless h2flow", "🇩🇪", model.VLESS, `{"network":"xhttp","xhttpSettings":{"h2Flow":{"enabled":true}}}`, "🇩🇪 🚀 VLESS XHTTP h2Flow"},
		{"wireguard", "🇩🇪", model.WireGuard, `{}`, "🇩🇪 🔐 WireGuard"},
		{"amneziawg", "🇩🇪", model.AmneziaWG, `{}`, "🇩🇪 🕶️ AmneziaWG 3.1"},
		{"hysteria2", "🇩🇪", model.Hysteria, `{}`, "🇩🇪 🌀 Hysteria2"},
		{"openvpn", "🇩🇪", model.OpenVPN, `{}`, "🇩🇪 🛡️ OpenVPN (Error-Free)"},
		{"fallback flag", "", model.OpenVPN, `{}`, "🌐 🛡️ OpenVPN (Error-Free)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FormatInboundRemark(tc.flag, tc.proto, tc.stream); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
