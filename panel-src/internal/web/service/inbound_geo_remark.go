package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

const (
	vpsGeoFallbackFlag = "🌐"
	vpsGeoSuccessTTL   = 6 * time.Hour
	vpsGeoErrorTTL     = 5 * time.Minute
	vpsGeoMaxBodyBytes = 4096
)

var (
	vpsCountryCacheMu    sync.Mutex
	vpsCountryCachedCode string
	vpsCountryCachedAt   time.Time
	vpsCountryHadSuccess bool
)

type geoEndpoint struct {
	url    string
	isJSON bool
}

var defaultGeoEndpoints = []geoEndpoint{
	{url: "https://ipinfo.io/country"},
	{url: "https://api.country.is/", isJSON: true},
	{url: "https://ifconfig.co/country-iso"},
}

// CountryCodeToFlag converts a two-letter ISO 3166-1 alpha-2 country code
// (such as "DE") to a Unicode regional-indicator flag emoji, falling back to "🌐".
func CountryCodeToFlag(code string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(code))
	if len(trimmed) != 2 {
		return vpsGeoFallbackFlag
	}
	r0 := trimmed[0]
	r1 := trimmed[1]
	if r0 < 'A' || r0 > 'Z' || r1 < 'A' || r1 > 'Z' {
		return vpsGeoFallbackFlag
	}
	return string([]rune{
		rune(0x1F1E6 + int(r0-'A')),
		rune(0x1F1E6 + int(r1-'A')),
	})
}

func isValidISOAlpha2(code string) bool {
	if len(code) != 2 {
		return false
	}
	return code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

func parseGeoCountryResponse(body []byte, isJSON bool) string {
	text := strings.TrimSpace(string(body))
	if isJSON {
		var payload struct {
			Country string `json:"country"`
		}
		if err := json.Unmarshal([]byte(text), &payload); err != nil {
			return ""
		}
		text = strings.TrimSpace(payload.Country)
	}
	upper := strings.ToUpper(text)
	if isValidISOAlpha2(upper) {
		return upper
	}
	return ""
}

func detectVPSCountryCodeWithClient(client *http.Client, endpoints []geoEndpoint) string {
	if envCode := strings.ToUpper(strings.TrimSpace(os.Getenv("XUI_VPS_COUNTRY"))); isValidISOAlpha2(envCode) {
		return envCode
	}
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ep.url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "3xui-work-sun-geo")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, vpsGeoMaxBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		if code := parseGeoCountryResponse(raw, ep.isJSON); code != "" {
			return code
		}
	}
	return ""
}

// DetectVPSFlag returns the cached VPS country flag emoji (e.g. "🇩🇪") or "🌐".
func DetectVPSFlag() string {
	if envCode := strings.ToUpper(strings.TrimSpace(os.Getenv("XUI_VPS_COUNTRY"))); isValidISOAlpha2(envCode) {
		return CountryCodeToFlag(envCode)
	}

	now := time.Now()
	vpsCountryCacheMu.Lock()
	ttl := vpsGeoErrorTTL
	if vpsCountryHadSuccess {
		ttl = vpsGeoSuccessTTL
	}
	if !vpsCountryCachedAt.IsZero() && now.Sub(vpsCountryCachedAt) < ttl {
		flag := CountryCodeToFlag(vpsCountryCachedCode)
		vpsCountryCacheMu.Unlock()
		return flag
	}
	vpsCountryCacheMu.Unlock()

	code := detectVPSCountryCodeWithClient(&http.Client{Timeout: 3 * time.Second}, defaultGeoEndpoints)

	vpsCountryCacheMu.Lock()
	vpsCountryCachedAt = time.Now()
	vpsCountryCachedCode = code
	vpsCountryHadSuccess = code != ""
	vpsCountryCacheMu.Unlock()

	return CountryCodeToFlag(code)
}

func formatVLESSRemarkTitle(streamSettings string) string {
	var stream struct {
		Network  string `json:"network"`
		Security string `json:"security"`
		XHTTP    *struct {
			H2Flow any `json:"h2Flow"`
		} `json:"xhttpSettings"`
	}
	if strings.TrimSpace(streamSettings) != "" {
		_ = json.Unmarshal([]byte(streamSettings), &stream)
	}
	network := strings.ToLower(strings.TrimSpace(stream.Network))
	security := strings.ToLower(strings.TrimSpace(stream.Security))
	if network == "xhttp" {
		if stream.XHTTP != nil && stream.XHTTP.H2Flow != nil {
			return "🚀 VLESS XHTTP h2Flow"
		}
		if security == "reality" {
			return "🚀 VLESS XHTTP REALITY"
		}
		return "🚀 VLESS XHTTP"
	}
	if security == "reality" {
		return "⚡ VLESS REALITY"
	}
	return "⚡ VLESS"
}

// FormatInboundRemark builds a canonical "<flag> <emoji> <Protocol>" remark string.
func FormatInboundRemark(flag string, protocol model.Protocol, streamSettings string) string {
	resolvedFlag := strings.TrimSpace(flag)
	if resolvedFlag == "" {
		resolvedFlag = vpsGeoFallbackFlag
	}
	var label string
	switch protocol {
	case model.VLESS:
		label = formatVLESSRemarkTitle(streamSettings)
	case model.WireGuard:
		label = "🔐 WireGuard"
	case model.AmneziaWG:
		label = "🕶️ AmneziaWG 3.1"
	case model.Hysteria:
		label = "🌀 Hysteria2"
	case model.OpenVPN:
		label = "🛡️ OpenVPN (Error-Free)"
	case model.TrustTunnel:
		label = "🛡️ TrustTunnel"
	case model.TUIC:
		label = "🚀 TUIC"
	case model.MASQUE:
		label = "🛰️ MASQUE"
	case model.Trojan:
		label = "🐴 Trojan"
	case model.VMESS:
		label = "🌀 VMess"
	case model.Shadowsocks:
		label = "🕶️ Shadowsocks"
	default:
		label = "🔌 " + strings.ToUpper(string(protocol))
	}
	return resolvedFlag + " " + label
}

// DefaultInboundRemark auto-detects the VPS flag and formats a default remark for inbound.
func DefaultInboundRemark(inbound *model.Inbound) string {
	if inbound == nil {
		return ""
	}
	return FormatInboundRemark(DetectVPSFlag(), inbound.Protocol, inbound.StreamSettings)
}
