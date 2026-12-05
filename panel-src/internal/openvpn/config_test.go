package openvpn

import (
	"strings"
	"testing"
)

func TestRenderServerConfigAndClientProfile(t *testing.T) {
	settings := InboundSettings{
		Subnet:      "10.8.0.0/24",
		DNS:         []string{"1.1.1.1", "8.8.8.8"},
		TLSMode:     "tls-crypt",
		DataCiphers: DefaultDataCiphers,
		Clients: []ClientSettings{
			{Email: "node-01-ovpn-main", Enable: true, SubID: "subtok123"},
		},
	}
	if _, err := EnsureInboundPKI(&settings, "ovpn-41194"); err != nil {
		t.Fatalf("EnsureInboundPKI failed: %v", err)
	}

	inst := Instance{
		Id:       8,
		Tag:      "in-41194-udp",
		Remark:   "🇩🇪 🛡️ OpenVPN (Error-Free)",
		Port:     41194,
		Enable:   true,
		Settings: settings,
	}

	serverConf, err := RenderServerConfig(inst, DefaultConfigDir, DefaultStatusDir)
	if err != nil {
		t.Fatalf("RenderServerConfig failed: %v", err)
	}
	for _, want := range []string{
		"port 41194",
		"proto udp",
		"dev tun-ovpn-8",
		"topology subnet",
		"server 10.8.0.0 255.255.255.0",
		"dh none",
		"user nobody",
		"group nogroup",
		"persist-key",
		"persist-tun",
		"explicit-exit-notify 1",
		"crl-verify /etc/x-ui/openvpn/crl-8.pem",
		"tls-crypt /etc/x-ui/openvpn/ta-8.key",
		"data-ciphers AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305",
		"auth SHA256",
		`push "redirect-gateway def1 bypass-dhcp"`,
		`push "dhcp-option DNS 1.1.1.1"`,
		`push "dhcp-option DNS 8.8.8.8"`,
		"management 127.0.0.1 7508",
		"status /run/openvpn/status-8.log 5",
		"status-version 2",
	} {
		if !strings.Contains(serverConf, want) {
			t.Fatalf("server.conf missing %q:\n%s", want, serverConf)
		}
	}

	profile, err := RenderClientProfile(inst, settings.Clients[0], "vpn.example.com")
	if err != nil {
		t.Fatalf("RenderClientProfile(tls-crypt) failed: %v", err)
	}
	for _, want := range []string{
		"# 🇩🇪 🛡️ OpenVPN (Error-Free) - node-01-ovpn-main",
		"remote vpn.example.com 41194",
		"proto udp",
		"remote-cert-tls server",
		"<ca>",
		"<cert>",
		"<key>",
		"<tls-crypt>",
	} {
		if !strings.Contains(profile, want) {
			t.Fatalf("client profile missing %q:\n%s", want, profile)
		}
	}

	inst.Settings.TLSMode = TLSModeAuth
	authConf, err := RenderServerConfig(inst, DefaultConfigDir, DefaultStatusDir)
	if err != nil {
		t.Fatalf("RenderServerConfig(tls-auth) failed: %v", err)
	}
	if !strings.Contains(authConf, "tls-auth /etc/x-ui/openvpn/ta-8.key 0") {
		t.Fatalf("expected tls-auth directive, got:\n%s", authConf)
	}
	authProfile, err := RenderClientProfile(inst, settings.Clients[0], "vpn.example.com")
	if err != nil {
		t.Fatalf("RenderClientProfile(tls-auth) failed: %v", err)
	}
	if !strings.Contains(authProfile, "key-direction 1\n<tls-auth>") {
		t.Fatalf("expected key-direction 1 + <tls-auth> block, got:\n%s", authProfile)
	}

	fullProfile, err := RenderClientProfileWithOptions(inst, settings.Clients[0], "vpn.example.com", ClientProfileOptions{})
	if err != nil {
		t.Fatalf("RenderClientProfileWithOptions(full) failed: %v", err)
	}
	if strings.Contains(fullProfile, "route-nopull") || strings.Contains(fullProfile, "\nroute ") {
		t.Fatalf("full profile must not contain split route directives:\n%s", fullProfile)
	}
	if strings.Contains(serverConf, "server-ipv6") || strings.Contains(serverConf, "route-ipv6") || strings.Contains(serverConf, "DNS6") {
		t.Fatalf("IPv4-only server.conf must not contain IPv6 directives:\n%s", serverConf)
	}
}

func TestRenderServerConfigAndClientProfileIPv6UDPAndTCP(t *testing.T) {
	udpSettings := InboundSettings{
		Proto:       ProtoUDP6,
		Subnet:      "10.8.11.0/24",
		SubnetIPv6:  "fd00:10:8:11::/64",
		DNS:         []string{"1.1.1.1", "8.8.8.8"},
		DNS6:        []string{"2606:4700:4700::1111", "2001:4860:4860::8888"},
		TLSMode:     DefaultTLSMode,
		DataCiphers: DefaultDataCiphers,
		Clients: []ClientSettings{
			{Email: "starter-openvpn-udp-v6", Enable: true, SubID: "subovpnv6udp"},
		},
	}
	if _, err := EnsureInboundPKI(&udpSettings, "OPENVPN-UDP-IPV6"); err != nil {
		t.Fatalf("EnsureInboundPKI(udp6): %v", err)
	}
	udpInst := Instance{
		Id:       11,
		Tag:      "OPENVPN-UDP-IPV6",
		Remark:   "🇩🇪 🛡️ OpenVPN [IPv6 UDP]",
		Listen:   "2001:db8::10",
		Port:     21194,
		Enable:   true,
		Settings: udpSettings,
	}

	udpServerConf, err := RenderServerConfig(udpInst, DefaultConfigDir, DefaultStatusDir)
	if err != nil {
		t.Fatalf("RenderServerConfig(udp6): %v", err)
	}
	for _, want := range []string{
		"local 2001:db8::10",
		"port 21194",
		"proto udp6",
		"dev tun-ovpn-11",
		"server 10.8.11.0 255.255.255.0",
		"server-ipv6 fd00:10:8:11::/64",
		`push "redirect-gateway def1 ipv6 bypass-dhcp"`,
		`push "route-ipv6 2000::/3"`,
		`push "dhcp-option DNS6 2606:4700:4700::1111"`,
		`push "dhcp-option DNS6 2001:4860:4860::8888"`,
		"explicit-exit-notify 1",
		"management 127.0.0.1 7511",
	} {
		if !strings.Contains(udpServerConf, want) {
			t.Fatalf("udp6 server.conf missing %q:\n%s", want, udpServerConf)
		}
	}

	udpProfile, err := RenderClientProfile(udpInst, udpSettings.Clients[0], "[2001:db8::10]")
	if err != nil {
		t.Fatalf("RenderClientProfile(udp6): %v", err)
	}
	for _, want := range []string{
		"proto udp6",
		"remote 2001:db8::10 21194",
		"<tls-crypt>",
	} {
		if !strings.Contains(udpProfile, want) {
			t.Fatalf("udp6 client profile missing %q:\n%s", want, udpProfile)
		}
	}

	tcpSettings := InboundSettings{
		Proto:       ProtoTCP6Server,
		Subnet:      "10.8.12.0/24",
		TLSMode:     DefaultTLSMode,
		DataCiphers: DefaultDataCiphers,
		Clients: []ClientSettings{
			{Email: "starter-openvpn-tcp-v6", Enable: true, SubID: "subovpnv6tcp"},
		},
	}
	if _, err := EnsureInboundPKI(&tcpSettings, "OPENVPN-TCP-IPV6"); err != nil {
		t.Fatalf("EnsureInboundPKI(tcp6): %v", err)
	}
	tcpInst := Instance{
		Id:       12,
		Tag:      "OPENVPN-TCP-IPV6",
		Remark:   "🇩🇪 🛡️ OpenVPN [IPv6 TCP]",
		Listen:   "2001:db8::10",
		Port:     21195,
		Enable:   true,
		Settings: tcpSettings,
	}

	tcpServerConf, err := RenderServerConfig(tcpInst, DefaultConfigDir, DefaultStatusDir)
	if err != nil {
		t.Fatalf("RenderServerConfig(tcp6-server): %v", err)
	}
	for _, want := range []string{
		"local 2001:db8::10",
		"port 21195",
		"proto tcp6-server",
		"dev tun-ovpn-12",
		"server 10.8.12.0 255.255.255.0",
		"server-ipv6 fd00:10:8:c::/64",
		`push "redirect-gateway def1 ipv6 bypass-dhcp"`,
		`push "route-ipv6 2000::/3"`,
		`push "dhcp-option DNS6 2606:4700:4700::1111"`,
		"management 127.0.0.1 7512",
	} {
		if !strings.Contains(tcpServerConf, want) {
			t.Fatalf("tcp6 server.conf missing %q:\n%s", want, tcpServerConf)
		}
	}
	if strings.Contains(tcpServerConf, "explicit-exit-notify") {
		t.Fatalf("tcp6-server server.conf must not emit explicit-exit-notify:\n%s", tcpServerConf)
	}

	tcpProfile, err := RenderClientProfile(tcpInst, tcpSettings.Clients[0], "2001:db8::10")
	if err != nil {
		t.Fatalf("RenderClientProfile(tcp6-client): %v", err)
	}
	for _, want := range []string{
		"proto tcp6-client",
		"remote 2001:db8::10 21195",
		"<tls-crypt>",
	} {
		if !strings.Contains(tcpProfile, want) {
			t.Fatalf("tcp6 client profile missing %q:\n%s", want, tcpProfile)
		}
	}
}
