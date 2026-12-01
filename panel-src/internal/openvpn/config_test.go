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

	splitProfile, err := RenderClientProfileWithOptions(inst, settings.Clients[0], "vpn.example.com", ClientProfileOptions{
		SplitRoute: true,
		Routes:     []string{"198.51.100.0/24"},
	})
	if err != nil {
		t.Fatalf("RenderClientProfileWithOptions(split) failed: %v", err)
	}
	if !strings.Contains(splitProfile, "route-nopull\nroute 198.51.100.0 255.255.255.0\n") {
		t.Fatalf("split profile missing route-nopull / route directive:\n%s", splitProfile)
	}
	if _, err := RenderClientProfileWithOptions(inst, settings.Clients[0], "vpn.example.com", ClientProfileOptions{
		SplitRoute: true,
		Routes:     []string{"not-a-cidr"},
	}); err == nil {
		t.Fatal("expected error for invalid split CIDR")
	}
}
