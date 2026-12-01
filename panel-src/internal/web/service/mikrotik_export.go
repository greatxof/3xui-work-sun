package service

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	wgutil "github.com/mhsanaei/3x-ui/v3/internal/util/wireguard"
)

const (
	MikroTikModeSplit = "split"
	MikroTikModeFull  = "full"
)

// SanitizeRouterOSValue strips control chars and RouterOS script-injection characters
// from quoted string values (comments, keys, remarks).
func SanitizeRouterOSValue(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range strings.TrimSpace(raw) {
		switch r {
		case '"', '$', ';', '\\', '`', '[', ']', '{', '}', '\r', '\n', '\t', '\x00':
			b.WriteByte('_')
		default:
			if r >= 0x20 && r != 0x7f {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// SanitizeRouterOSIdent restricts identifiers (interface/table names) to [A-Za-z0-9_-].
func SanitizeRouterOSIdent(raw, fallback string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	cleaned := strings.Trim(b.String(), "-_")
	if cleaned == "" {
		return fallback
	}
	if len(cleaned) > 32 {
		cleaned = cleaned[:32]
	}
	return cleaned
}

// RenderMikroTikWireGuardRSC builds a MikroTik RouterOS 7.x WireGuard .rsc configuration script.
// Stock RouterOS 7 does not support AmneziaWG 3.1 obfuscation; AWG inbounds emit an explicit
// compatibility notice while WireGuard inbounds emit full ready-to-import RouterOS 7 commands.
func RenderMikroTikWireGuardRSC(
	inbound *model.Inbound,
	client model.Client,
	endpointHost string,
	mode string,
) (string, error) {
	if inbound == nil {
		return "", fmt.Errorf("inbound is required")
	}
	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = MikroTikModeSplit
	}
	if normMode != MikroTikModeSplit && normMode != MikroTikModeFull {
		return "", fmt.Errorf("invalid mikrotik mode %q: must be split or full", mode)
	}
	if inbound.Protocol == model.AmneziaWG {
		return "", fmt.Errorf("stock MikroTik RouterOS 7 does not support AmneziaWG 3.1 obfuscation (Jc/Jmin/Jmax/S1..S4/H1..H4); use native AmneziaWG .conf export")
	}
	if inbound.Protocol != model.WireGuard {
		return "", fmt.Errorf("mikrotik .rsc export requires a WireGuard inbound (got %s)", inbound.Protocol)
	}

	var wgSettings struct {
		SecretKey string  `json:"secretKey"`
		MTU       float64 `json:"mtu"`
	}
	_ = json.Unmarshal([]byte(inbound.Settings), &wgSettings)
	serverPub := ""
	if strings.TrimSpace(wgSettings.SecretKey) != "" {
		pub, err := wgutil.PublicKeyFromPrivate(wgSettings.SecretKey)
		if err != nil {
			return "", fmt.Errorf("derive server public key: %w", err)
		}
		serverPub = pub
	}
	if serverPub == "" {
		return "", fmt.Errorf("wireguard inbound missing server key")
	}
	if strings.TrimSpace(client.PrivateKey) == "" {
		return "", fmt.Errorf("wireguard client %q missing privateKey", client.Email)
	}
	host := SanitizeRouterOSValue(endpointHost)
	if host == "" {
		return "", fmt.Errorf("endpoint host is required")
	}

	mtu := int(wgSettings.MTU)
	if mtu <= 0 {
		mtu = 1420
	}
	ka := client.KeepAliveSeconds()
	if ka <= 0 {
		ka = 25
	}

	ifaceName := SanitizeRouterOSIdent(fmt.Sprintf("wg-vpn-%d", inbound.Id), "wg-vpn")
	clientIP := fmt.Sprintf("%s/32", net.IPv4(10, 89, 8, 2).String())
	if len(client.AllowedIPs) > 0 && strings.TrimSpace(client.AllowedIPs[0]) != "" {
		clientIP = SanitizeRouterOSValue(client.AllowedIPs[0])
	}
	comment := SanitizeRouterOSValue(strings.TrimSpace(inbound.Remark) + " - " + strings.TrimSpace(client.Email))
	privKey := SanitizeRouterOSValue(client.PrivateKey)
	pubKey := SanitizeRouterOSValue(serverPub)
	psk := SanitizeRouterOSValue(client.PreSharedKey)
	anyRoute := (&net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}).String()
	cidrStr := func(a, b, c, d byte, bits int) string {
		return (&net.IPNet{IP: net.IPv4(a, b, c, d), Mask: net.CIDRMask(bits, 32)}).String()
	}

	var b strings.Builder
	b.WriteString("# MikroTik RouterOS 7.x WireGuard profile (3xui-work-sun)\n")
	b.WriteString(fmt.Sprintf("# Client: %s | Mode: %s\n", SanitizeRouterOSValue(client.Email), normMode))
	b.WriteString("# NOTE: Stock MikroTik RouterOS 7 supports WireGuard only (not AmneziaWG 3.1 obfuscation).\n\n")

	b.WriteString(fmt.Sprintf("/interface wireguard add name=%s mtu=%d private-key=\"%s\" comment=\"%s\"\n",
		ifaceName, mtu, privKey, comment))

	peerLine := fmt.Sprintf("/interface wireguard peers add interface=%s public-key=\"%s\"", ifaceName, pubKey)
	if psk != "" {
		peerLine += fmt.Sprintf(" preshared-key=\"%s\"", psk)
	}
	peerLine += fmt.Sprintf(" endpoint-address=\"%s\" endpoint-port=%d allowed-address=%s persistent-keepalive=%ds comment=\"%s\"\n",
		host, inbound.Port, anyRoute, ka, comment)
	b.WriteString(peerLine)

	b.WriteString(fmt.Sprintf("/ip address add address=%s interface=%s comment=\"%s\"\n", clientIP, ifaceName, comment))
	b.WriteString("/routing table add name=vpn-wg fib\n")
	b.WriteString(fmt.Sprintf("/ip route add dst-address=%s gateway=%s routing-table=vpn-wg comment=\"%s\"\n", anyRoute, ifaceName, comment))
	b.WriteString(fmt.Sprintf("/ip firewall nat add chain=srcnat out-interface=%s action=masquerade comment=\"%s\"\n", ifaceName, comment))

	for _, cidr := range []string{
		cidrStr(10, 0, 0, 0, 8),
		cidrStr(172, 16, 0, 0, 12),
		cidrStr(192, 168, 0, 0, 16),
		cidrStr(100, 64, 0, 0, 10),
		cidrStr(169, 254, 0, 0, 16),
	} {
		b.WriteString(fmt.Sprintf("/ip firewall address-list add list=vpn-bypass-list address=%s comment=\"RFC1918/LAN bypass\"\n", cidr))
	}

	if normMode == MikroTikModeSplit {
		b.WriteString(fmt.Sprintf("/ip firewall address-list add list=vpn-route-list address=%s comment=\"Example CDN/AI subnet\"\n", cidrStr(104, 16, 0, 0, 12)))
		b.WriteString(fmt.Sprintf("/ip firewall address-list add list=vpn-route-list address=%s comment=\"Example Telegram subnet\"\n", cidrStr(149, 154, 160, 0, 20)))
		b.WriteString("# RouterOS 7 domain-based split example (add any target domains):\n")
		b.WriteString("# /ip firewall address-list add list=vpn-route-list address=chatgpt.com\n")
		b.WriteString("# /ip firewall address-list add list=vpn-route-list address=youtube.com\n")
		b.WriteString("/ip firewall mangle add chain=prerouting dst-address-list=vpn-bypass-list action=accept comment=\"Bypass LAN\"\n")
		b.WriteString(fmt.Sprintf("/ip firewall mangle add chain=prerouting src-address-list=!vpn-bypass-list dst-address-list=vpn-route-list action=mark-routing new-routing-mark=vpn-wg passthrough=no comment=\"%s\"\n", comment))
	} else {
		b.WriteString(fmt.Sprintf("/ip firewall address-list add list=vpn-bypass-list address=\"%s\" comment=\"VPN server endpoint\"\n", host))
		b.WriteString("/ip firewall mangle add chain=prerouting dst-address-list=vpn-bypass-list action=accept comment=\"Bypass LAN and VPN endpoint\"\n")
		b.WriteString(fmt.Sprintf("/ip firewall mangle add chain=prerouting dst-address-list=!vpn-bypass-list action=mark-routing new-routing-mark=vpn-wg passthrough=no comment=\"%s\"\n", comment))
	}

	return b.String(), nil
}

// ExportMikroTikWireGuardRSC resolves an inbound/client by email and renders a RouterOS 7 .rsc profile.
func (s *InboundService) ExportMikroTikWireGuardRSC(inboundID int, email, requestHost, mode string) (string, string, int, error) {
	inbound, err := s.GetInbound(inboundID)
	if err != nil || inbound == nil {
		return "", "", http.StatusNotFound, fmt.Errorf("inbound not found")
	}
	if inbound.Protocol == model.AmneziaWG {
		return "", "", http.StatusBadRequest, fmt.Errorf("stock MikroTik RouterOS 7 does not support AmneziaWG 3.1 obfuscation; export standard .conf instead")
	}
	if inbound.Protocol != model.WireGuard {
		return "", "", http.StatusBadRequest, fmt.Errorf("inbound %d is not WireGuard", inboundID)
	}
	clients, err := s.GetClients(inbound)
	if err != nil {
		return "", "", http.StatusInternalServerError, err
	}
	for _, c := range clients {
		if !strings.EqualFold(c.Email, email) {
			continue
		}
		host := resolveOpenVPNRemoteHost(inbound, requestHost)
		script, err := RenderMikroTikWireGuardRSC(inbound, c, host, mode)
		if err != nil {
			return "", "", http.StatusBadRequest, err
		}
		return c.Email, script, http.StatusOK, nil
	}
	return "", "", http.StatusNotFound, fmt.Errorf("client not found")
}
