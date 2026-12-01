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

func TestRenderMikroTikWireGuardRSC_SplitFullAndInjectionSanitization(t *testing.T) {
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

	splitRSC, err := RenderMikroTikWireGuardRSC(ib, client, "vpn.example.com", MikroTikModeSplit)
	if err != nil {
		t.Fatalf("RenderMikroTikWireGuardRSC(split) failed: %v", err)
	}
	for _, want := range []string{
		"/interface wireguard add name=wg-vpn-4 mtu=1420",
		"persistent-keepalive=25s",
		"/routing table add name=vpn-wg fib",
		"/ip route add dst-address=0.0.0.0/0 gateway=wg-vpn-4 routing-table=vpn-wg",
		"/ip firewall nat add chain=srcnat out-interface=wg-vpn-4 action=masquerade",
		"list=vpn-bypass-list",
		"list=vpn-route-list",
		"action=mark-routing new-routing-mark=vpn-wg passthrough=no",
	} {
		if !strings.Contains(splitRSC, want) {
			t.Fatalf("split .rsc missing %q:\n%s", want, splitRSC)
		}
	}
	// Ensure injected commands/metacharacters cannot escape comments or inject commands on new lines.
	if strings.Contains(splitRSC, "\n/user add") || strings.Contains(splitRSC, "\n/system reset") || strings.Contains(splitRSC, "$inject") {
		t.Fatalf("RouterOS injection character survived sanitization:\n%s", splitRSC)
	}

	fullRSC, err := RenderMikroTikWireGuardRSC(ib, client, "vpn.example.com", MikroTikModeFull)
	if err != nil {
		t.Fatalf("RenderMikroTikWireGuardRSC(full) failed: %v", err)
	}
	if !strings.Contains(fullRSC, "dst-address-list=!vpn-bypass-list action=mark-routing new-routing-mark=vpn-wg") {
		t.Fatalf("full .rsc missing full-tunnel mangle rule:\n%s", fullRSC)
	}
	if strings.Contains(fullRSC, "/ip firewall address-list add list=vpn-route-list") {
		t.Fatalf("full .rsc should not emit split vpn-route-list entries:\n%s", fullRSC)
	}

	// AmneziaWG must refuse .rsc cleanly with compatibility explanation.
	awgIB := &model.Inbound{Id: 5, Protocol: model.AmneziaWG}
	if _, err := RenderMikroTikWireGuardRSC(awgIB, client, "vpn.example.com", MikroTikModeSplit); err == nil || !strings.Contains(err.Error(), "AmneziaWG 3.1") {
		t.Fatalf("expected AmneziaWG compatibility error, got: %v", err)
	}
}
