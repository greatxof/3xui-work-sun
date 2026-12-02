package service

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func testWGKeyB64(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
	return base64.StdEncoding.EncodeToString(b)
}

func TestRenderMikroTikWireGuardRSC_FullAndInjectionSanitization(t *testing.T) {
	serverPriv := testWGKeyB64(t)
	clientPriv := testWGKeyB64(t)

	ib := &model.Inbound{
		Id:       4,
		Tag:      "WIREGUARD",
		Remark:   `Evil"; /system reset-configuration; $inject [bad]`,
		Port:     51820,
		Protocol: model.WireGuard,
		Settings: `{"secretKey":"` + serverPriv + `","mtu":1420}`,
	}
	client := model.Client{
		Email:        "alice\n; /user add name=pwn",
		PrivateKey:   clientPriv,
		PreSharedKey: testWGKeyB64(t),
		AllowedIPs:   []string{"10.89.8.2/32"},
		KeepAlive:    model.KeepAlivePtr(25),
	}

	fullRSC, err := RenderMikroTikWireGuardRSC(ib, client, "vpn.example.com", MikroTikModeFull)
	if err != nil {
		t.Fatalf("RenderMikroTikWireGuardRSC(full) failed: %v", err)
	}
	for _, want := range []string{
		"/interface wireguard add name=wg-vpn-4 mtu=1420",
		"persistent-keepalive=25s",
		":local endpointIp [:resolve \"vpn.example.com\"]",
		"/ip route add dst-address=($endpointIp . \"/32\") gateway=$wanGw routing-table=main",
		"/routing table add name=vpn-wg fib",
		"/ip route add dst-address=0.0.0.0/0 gateway=wg-vpn-4 routing-table=vpn-wg",
		"/ip firewall nat add chain=srcnat out-interface=wg-vpn-4 action=masquerade",
		"list=vpn-bypass-list",
		"dst-address-list=!vpn-bypass-list action=mark-routing new-routing-mark=vpn-wg passthrough=no",
	} {
		if !strings.Contains(fullRSC, want) {
			t.Fatalf("full .rsc missing %q:\n%s", want, fullRSC)
		}
	}
	if strings.Contains(fullRSC, "/ip firewall address-list add list=vpn-route-list") {
		t.Fatalf("full .rsc should not emit split vpn-route-list entries:\n%s", fullRSC)
	}
	// Ensure injected commands/metacharacters cannot escape comments or inject commands on new lines.
	if strings.Contains(fullRSC, "\n/user add") || strings.Contains(fullRSC, "\n/system reset") || strings.Contains(fullRSC, "$inject") {
		t.Fatalf("RouterOS injection character survived sanitization:\n%s", fullRSC)
	}

	// Default empty mode resolves to full; split mode is rejected.
	defaultRSC, err := RenderMikroTikWireGuardRSC(ib, client, "198.51.100.1", "")
	if err != nil {
		t.Fatalf("RenderMikroTikWireGuardRSC(default) failed: %v", err)
	}
	if !strings.Contains(defaultRSC, `:local endpointIp "198.51.100.1"`) {
		t.Fatalf("IPv4 endpoint missing literal local endpointIp:\n%s", defaultRSC)
	}
	if _, err := RenderMikroTikWireGuardRSC(ib, client, "vpn.example.com", "split"); err == nil {
		t.Fatal("expected split mode to be rejected")
	}

	// AmneziaWG must refuse .rsc cleanly with compatibility explanation.
	awgIB := &model.Inbound{Id: 5, Protocol: model.AmneziaWG}
	if _, err := RenderMikroTikWireGuardRSC(awgIB, client, "vpn.example.com", MikroTikModeFull); err == nil || !strings.Contains(err.Error(), "AmneziaWG 3.1") {
		t.Fatalf("expected AmneziaWG compatibility error, got: %v", err)
	}
}
