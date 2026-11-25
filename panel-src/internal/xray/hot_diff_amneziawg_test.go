package xray

import (
	"encoding/json"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/util/json_util"
)

func testAwgRelayInbound(tag string, id, port int, emails ...string) InboundConfig {
	type acc struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	accounts := make([]acc, 0, len(emails))
	for _, e := range emails {
		accounts = append(accounts, acc{User: e, Pass: "loopback-test-pass"})
	}
	settings, _ := json.Marshal(map[string]any{
		"auth":     "password",
		"udp":      true,
		"accounts": accounts,
	})
	return InboundConfig{
		Listen:             json_util.RawMessage(`"127.0.0.1"`),
		Port:               port,
		Protocol:           "socks",
		AmneziaWGRelay:     true,
		AmneziaWGInboundID: id,
		Settings:           json_util.RawMessage(settings),
		Tag:                tag,
	}
}

func TestComputeHotDiff_AmneziaWGPeerChurnUsesRelayChangesWithoutRestart(t *testing.T) {
	vless := InboundConfig{
		Listen:   json_util.RawMessage(`"0.0.0.0"`),
		Port:     8443,
		Protocol: "vless",
		Tag:      "VLESS-REALITY-XHTTP-H2",
		Settings: json_util.RawMessage(`{"clients":[],"decryption":"none"}`),
	}
	baseCfg := &Config{
		InboundConfigs: []InboundConfig{
			vless,
			testAwgRelayInbound("AMNEZIAWG-3.1", 5, 65105, "alice@test"),
		},
	}

	// Add peer (including non-ASCII email)
	addedCfg := &Config{
		InboundConfigs: []InboundConfig{
			vless,
			testAwgRelayInbound("AMNEZIAWG-3.1", 5, 65105, "alice@test", "новый@test"),
		},
	}
	diff, ok := ComputeHotDiff(baseCfg, addedCfg)
	if !ok {
		t.Fatal("ComputeHotDiff(add AWG peer) returned ok=false, would force Xray restart")
	}
	if len(diff.AmneziaWGRelayChanges) != 1 || len(diff.RemovedInboundTags) != 0 || len(diff.AddedInbounds) != 0 {
		t.Fatalf("unexpected diff on AWG peer add: %+v", diff)
	}
	if diff.DropsUsers() {
		t.Fatal("DropsUsers() should be false for AWG relay add")
	}

	// Delete / disable AWG peer -> must still route through AmneziaWGRelayChanges, NOT DroppedClients restart
	removedCfg := &Config{
		InboundConfigs: []InboundConfig{
			vless,
			testAwgRelayInbound("AMNEZIAWG-3.1", 5, 65105, "alice@test"),
		},
	}
	diffDel, ok := ComputeHotDiff(addedCfg, removedCfg)
	if !ok {
		t.Fatal("ComputeHotDiff(delete AWG peer) returned ok=false, would force Xray restart")
	}
	if len(diffDel.AmneziaWGRelayChanges) != 1 || diffDel.DropsUsers() {
		t.Fatalf("AWG peer deletion leaked into restart-triggering diff: %+v", diffDel)
	}

	// Disable last AWG peer (socks relay removed cleanly) -> hot-applicable via AmneziaWGRelayChanges
	emptyCfg := &Config{InboundConfigs: []InboundConfig{vless}}
	diffEmpty, ok := ComputeHotDiff(removedCfg, emptyCfg)
	if !ok || len(diffEmpty.AmneziaWGRelayChanges) != 1 || diffEmpty.AmneziaWGRelayChanges[0].Next != nil {
		t.Fatalf("ComputeHotDiff(last AWG peer disabled) = (%+v, %v)", diffEmpty, ok)
	}
	// Re-add first AWG peer from empty -> hot-applicable via AmneziaWGRelayChanges
	diffReadd, ok := ComputeHotDiff(emptyCfg, removedCfg)
	if !ok || len(diffReadd.AmneziaWGRelayChanges) != 1 || diffReadd.AmneziaWGRelayChanges[0].Previous != nil {
		t.Fatalf("ComputeHotDiff(first AWG peer added) = (%+v, %v)", diffReadd, ok)
	}
}
