package sub

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

const (
	// DefaultDualStackStateFile is the runtime JSON state written by the
	// installer/CLI when IPv6 Dual-Stack is evaluated.
	DefaultDualStackStateFile = "/var/lib/3xui-work-sun/dualstack-state.json"
	// DualStackStateEnvVar overrides DefaultDualStackStateFile.
	DualStackStateEnvVar = "XUI_DUALSTACK_STATE_FILE"
)

// DualStackState describes the host's Dual-Stack IPv6 readiness state.
type DualStackState struct {
	IPv6Enabled   bool   `json:"ipv6_enabled"`
	PublicIPv6    string `json:"public_ipv6"`
	RequestedMode string `json:"requested_mode,omitempty"`
	Reason        string `json:"reason,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

func resolveDualStackStatePath(override string) string {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return trimmed
	}
	if env := strings.TrimSpace(os.Getenv(DualStackStateEnvVar)); env != "" {
		return env
	}
	if testing.Testing() {
		return ""
	}
	return DefaultDualStackStateFile
}

func parseValidatedPublicIPv6(raw string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
	if trimmed == "" {
		return ""
	}
	ip := net.ParseIP(trimmed)
	if ip == nil || ip.To4() != nil {
		return ""
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return ""
	}
	return ip.String()
}

func (s *SubService) activeDualStackIPv6() string {
	var override string
	if s != nil {
		override = s.dualStackStateFile
	}
	path := resolveDualStackStatePath(override)
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var state DualStackState
	if err := json.Unmarshal(data, &state); err != nil || !state.IPv6Enabled {
		return ""
	}
	return parseValidatedPublicIPv6(state.PublicIPv6)
}

func isDualStackProtocol(protocol model.Protocol) bool {
	switch protocol {
	case model.VLESS, model.Hysteria, model.WireGuard, model.AmneziaWG:
		return true
	default:
		return false
	}
}

func isDomainHostname(host string) bool {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	return trimmed != "" && net.ParseIP(trimmed) == nil
}

func inboundTLSServerNameBlank(inbound *model.Inbound) bool {
	if inbound == nil {
		return true
	}
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	tlsSettings, _ := stream["tlsSettings"].(map[string]any)
	if tlsSettings == nil {
		return true
	}
	serverName, _ := tlsSettings["serverName"].(string)
	return strings.TrimSpace(serverName) == ""
}

// withDualStackEndpoints appends an IPv6 fallback endpoint after a single
// domain/IPv4 endpoint when Dual-Stack IPv6 is active for local Dual-Stack
// protocols (VLESS, Hysteria, WireGuard, AmneziaWG).
func (s *SubService) withDualStackEndpoints(inbound *model.Inbound, eps []map[string]any) []map[string]any {
	if s == nil || inbound == nil || inbound.NodeID != nil || !isDualStackProtocol(inbound.Protocol) || len(eps) != 1 {
		return eps
	}
	ipv6 := s.activeDualStackIPv6()
	if ipv6 == "" {
		return eps
	}
	ep := eps[0]
	if ep == nil || isHostEndpoint(ep) {
		return eps
	}
	dest, _ := ep["dest"].(string)
	dest = strings.TrimSpace(dest)
	if dest == "" || !isRoutableHost(dest) {
		return eps
	}
	trimmedDest := strings.Trim(dest, "[]")
	if ip := net.ParseIP(trimmedDest); ip != nil && ip.To4() == nil {
		return eps
	}

	ep6 := cloneStreamForExternalProxy(ep)
	if ep6 == nil {
		ep6 = map[string]any{}
	}
	ep6["dest"] = ipv6
	ep6["dualStackRemarkSuffix"] = " [IPv6]"
	if sni, _ := ep6["sni"].(string); strings.TrimSpace(sni) == "" {
		if isDomainHostname(dest) && inboundTLSServerNameBlank(inbound) {
			ep6["sni"] = trimmedDest
		}
	}
	// Keep the primary (domain) endpoint SNI identical to the IPv6 copy so
	// Clash/Mihomo never sees a blank servername on the original proxy.
	if sniV6, _ := ep6["sni"].(string); strings.TrimSpace(sniV6) != "" {
		if sni, _ := ep["sni"].(string); strings.TrimSpace(sni) == "" {
			ep1 := cloneStreamForExternalProxy(ep)
			if ep1 == nil {
				ep1 = map[string]any{}
			}
			ep1["sni"] = sniV6
			ep = ep1
		}
	}
	return []map[string]any{ep, ep6}
}

func toExternalProxyMaps(raw []any) []map[string]any {
	if len(raw) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if ep, ok := item.(map[string]any); ok && ep != nil {
			out = append(out, ep)
		}
	}
	return out
}
