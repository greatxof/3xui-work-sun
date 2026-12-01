package openvpn

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
)

func formatIPv4Mask(mask net.IPMask) string {
	if len(mask) != net.IPv4len {
		return formatIPv4Mask(net.CIDRMask(24, 32))
	}
	return fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3])
}

func ServerFilePaths(configDir, statusDir string, inboundID int) (confPath, caPath, certPath, keyPath, tlsPath, crlPath, statusPath string) {
	return filepath.Join(configDir, fmt.Sprintf("server-%d.conf", inboundID)),
		filepath.Join(configDir, fmt.Sprintf("ca-%d.crt", inboundID)),
		filepath.Join(configDir, fmt.Sprintf("server-%d.crt", inboundID)),
		filepath.Join(configDir, fmt.Sprintf("server-%d.key", inboundID)),
		filepath.Join(configDir, fmt.Sprintf("ta-%d.key", inboundID)),
		filepath.Join(configDir, fmt.Sprintf("crl-%d.pem", inboundID)),
		filepath.Join(statusDir, fmt.Sprintf("status-%d.log", inboundID))
}

func ipv4CIDR(a, b, c, d byte, prefix int) string {
	return (&net.IPNet{IP: net.IPv4(a, b, c, d), Mask: net.CIDRMask(prefix, 32)}).String()
}

func isUnspecifiedListen(raw string) bool {
	if raw == "" || raw == "::0" {
		return true
	}
	if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
		return ip.IsUnspecified()
	}
	return false
}

func RenderServerConfig(inst Instance, configDir, statusDir string) (string, error) {
	if inst.Id <= 0 {
		return "", fmt.Errorf("openvpn: invalid inbound id %d", inst.Id)
	}
	if inst.Port <= 0 || inst.Port > 65535 {
		return "", fmt.Errorf("openvpn: invalid port %d", inst.Port)
	}
	NormalizeSettings(&inst.Settings)
	netIP, mask, err := ValidateSubnetCIDR(inst.Settings.Subnet)
	if err != nil {
		return "", err
	}

	_, caPath, certPath, keyPath, tlsPath, crlPath, statusPath := ServerFilePaths(configDir, statusDir, inst.Id)
	caPath = filepath.ToSlash(caPath)
	certPath = filepath.ToSlash(certPath)
	keyPath = filepath.ToSlash(keyPath)
	tlsPath = filepath.ToSlash(tlsPath)
	crlPath = filepath.ToSlash(crlPath)
	statusPath = filepath.ToSlash(statusPath)
	lines := make([]string, 0, 32)
	listen := strings.TrimSpace(inst.Listen)
	if !isUnspecifiedListen(listen) {
		lines = append(lines, "local "+listen)
	}
	lines = append(lines,
		fmt.Sprintf("port %d", inst.Port),
		"proto udp",
		"dev "+InterfaceName(inst.Id),
		"dev-type tun",
		"topology subnet",
		fmt.Sprintf("server %s %s", netIP.String(), formatIPv4Mask(mask)),
		"dh none",
		"ca "+caPath,
		"cert "+certPath,
		"key "+keyPath,
		"crl-verify "+crlPath,
	)
	if inst.Settings.TLSMode == TLSModeAuth {
		lines = append(lines, fmt.Sprintf("tls-auth %s 0", tlsPath))
	} else {
		lines = append(lines, "tls-crypt "+tlsPath)
	}
	lines = append(lines,
		"data-ciphers "+inst.Settings.DataCiphers,
		"auth SHA256",
		`push "redirect-gateway def1 bypass-dhcp"`,
	)
	for _, dns := range inst.Settings.DNS {
		lines = append(lines, fmt.Sprintf(`push "dhcp-option DNS %s"`, dns))
	}
	lines = append(lines,
		"keepalive 10 60",
		"user nobody",
		"group nogroup",
		"persist-key",
		"persist-tun",
		"explicit-exit-notify 1",
		fmt.Sprintf("management %s %d", net.IPv4(127, 0, 0, 1).String(), ManagementPort(inst.Id)),
		fmt.Sprintf("status %s 5", statusPath),
		"status-version 2",
		"verb 3",
	)
	return strings.Join(lines, "\n") + "\n", nil
}

// ClientProfileOptions controls optional routing directives in generated .ovpn files.
type ClientProfileOptions struct {
	SplitRoute bool
	Routes     []string
}

var defaultSplitRouteCIDRs = []string{
	ipv4CIDR(91, 108, 4, 0, 22),
	ipv4CIDR(149, 154, 160, 0, 20),
	ipv4CIDR(104, 16, 0, 0, 12),
	ipv4CIDR(172, 64, 0, 0, 13),
}

func RenderClientProfile(inst Instance, client ClientSettings, remoteHost string) (string, error) {
	return RenderClientProfileWithOptions(inst, client, remoteHost, ClientProfileOptions{})
}

func RenderClientProfileWithOptions(inst Instance, client ClientSettings, remoteHost string, opts ClientProfileOptions) (string, error) {
	host := strings.TrimSpace(remoteHost)
	if host == "" {
		return "", fmt.Errorf("openvpn: remote host is required for client %q", client.Email)
	}
	if inst.Port <= 0 || inst.Port > 65535 {
		return "", fmt.Errorf("openvpn: invalid port %d", inst.Port)
	}
	if strings.TrimSpace(inst.Settings.CACert) == "" || strings.TrimSpace(client.Cert) == "" || strings.TrimSpace(client.Key) == "" || strings.TrimSpace(inst.Settings.TLSKey) == "" {
		return "", fmt.Errorf("openvpn: incomplete PKI material for client %q", client.Email)
	}
	NormalizeSettings(&inst.Settings)

	var b strings.Builder
	if inst.Remark != "" || client.Email != "" {
		fmt.Fprintf(&b, "# %s - %s\n", strings.TrimSpace(inst.Remark), strings.TrimSpace(client.Email))
	}
	lines := []string{
		"client",
		"dev tun",
		"proto udp",
		fmt.Sprintf("remote %s %d", host, inst.Port),
		"resolv-retry infinite",
		"nobind",
		"persist-key",
		"persist-tun",
		"remote-cert-tls server",
		"data-ciphers " + inst.Settings.DataCiphers,
		"auth SHA256",
		"verb 3",
	}
	if opts.SplitRoute {
		lines = append(lines, "route-nopull")
		cidrs := opts.Routes
		if len(cidrs) == 0 {
			cidrs = defaultSplitRouteCIDRs
		}
		for _, cidr := range cidrs {
			trimmed := strings.TrimSpace(cidr)
			if trimmed == "" {
				continue
			}
			_, ipNet, err := net.ParseCIDR(trimmed)
			if err != nil || ipNet == nil || ipNet.IP.To4() == nil {
				return "", fmt.Errorf("openvpn: invalid split route CIDR %q", cidr)
			}
			lines = append(lines, fmt.Sprintf("route %s %s", ipNet.IP.To4().String(), formatIPv4Mask(ipNet.Mask)))
		}
	}
	b.WriteString(strings.Join(lines, "\n"))
	b.WriteByte('\n')

	writeBlock := func(tag, body string) {
		fmt.Fprintf(&b, "<%s>\n%s\n</%s>\n", tag, strings.TrimSpace(body), tag)
	}
	writeBlock("ca", inst.Settings.CACert)
	writeBlock("cert", client.Cert)
	writeBlock("key", client.Key)
	if inst.Settings.TLSMode == TLSModeAuth {
		b.WriteString("key-direction 1\n")
		writeBlock("tls-auth", inst.Settings.TLSKey)
	} else {
		writeBlock("tls-crypt", inst.Settings.TLSKey)
	}
	return b.String(), nil
}
