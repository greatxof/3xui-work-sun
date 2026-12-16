package service

import (
	"encoding/json"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestInjectTrustTunnelSocks(t *testing.T) {
	socksSettings := `{
		"hostname": "entry.example.com",
		"forwardMode": "socks5",
		"clients": [
			{"email": "alice@example.com", "username": "alice", "password": "strong-password-1", "enable": true},
			{"email": "disabled@example.com", "username": "disabled", "password": "ignored", "enable": false}
		]
	}`
	directSettings := `{
		"hostname": "entry.example.com",
		"forwardMode": "direct",
		"clients": [
			{"email": "bob@example.com", "username": "bob", "password": "pw", "enable": true}
		]
	}`
	emptySocksSettings := `{
		"hostname": "entry.example.com",
		"forwardMode": "socks5",
		"clients": []
	}`

	cfg := &xray.Config{}
	injectTrustTunnelSocks(cfg, []*model.Inbound{
		{Id: 12, Tag: "TT-H2-STEALTH", Protocol: model.TrustTunnel, Enable: true, Settings: directSettings},
		{Id: 18, Tag: "CASCADE-TRUSTTUNNEL", Protocol: model.TrustTunnel, Enable: true, Settings: socksSettings},
		{Id: 19, Tag: "CASCADE-TT-EMPTY", Protocol: model.TrustTunnel, Enable: true, Settings: emptySocksSettings},
		{Id: 20, Tag: "CASCADE-TT-OFF", Protocol: model.TrustTunnel, Enable: false, Settings: socksSettings},
	})

	if len(cfg.InboundConfigs) != 2 {
		t.Fatalf("expected 2 injected socks5 bridges, got %d", len(cfg.InboundConfigs))
	}

	first := cfg.InboundConfigs[0]
	if first.Tag != "CASCADE-TRUSTTUNNEL" || first.Port != trusttunnel.Socks5Port(18) || first.Protocol != "socks" {
		t.Fatalf("unexpected first bridge: %+v", first)
	}
	var parsedSettings struct {
		Auth     string `json:"auth"`
		UDP      bool   `json:"udp"`
		IP       string `json:"ip"`
		Accounts []struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(first.Settings, &parsedSettings); err != nil {
		t.Fatalf("unmarshal bridge settings: %v", err)
	}
	if parsedSettings.Auth != "password" || !parsedSettings.UDP || parsedSettings.IP != "127.0.0.1" {
		t.Fatalf("expected password auth + udp=true + loopback IP, got %+v", parsedSettings)
	}
	if len(parsedSettings.Accounts) != 1 || parsedSettings.Accounts[0].User != "alice" || parsedSettings.Accounts[0].Pass != "strong-password-1" {
		t.Fatalf("expected only active client account, got %+v", parsedSettings.Accounts)
	}

	var parsedSniff struct {
		Enabled      bool     `json:"enabled"`
		DestOverride []string `json:"destOverride"`
		RouteOnly    bool     `json:"routeOnly"`
	}
	if err := json.Unmarshal(first.Sniffing, &parsedSniff); err != nil {
		t.Fatalf("unmarshal bridge sniffing: %v", err)
	}
	if !parsedSniff.Enabled || !parsedSniff.RouteOnly || len(parsedSniff.DestOverride) != 3 {
		t.Fatalf("unexpected bridge sniffing: %+v", parsedSniff)
	}

	// Empty active-clients inbound must still enforce password auth with a random guard account.
	second := cfg.InboundConfigs[1]
	var emptyParsed struct {
		Auth     string `json:"auth"`
		Accounts []struct {
			User string `json:"user"`
			Pass string `json:"pass"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(second.Settings, &emptyParsed); err != nil {
		t.Fatalf("unmarshal empty bridge settings: %v", err)
	}
	if emptyParsed.Auth != "password" || len(emptyParsed.Accounts) != 1 || emptyParsed.Accounts[0].User == "" || emptyParsed.Accounts[0].Pass == "" {
		t.Fatalf("empty socks5 bridge must enforce random password guard, got %+v", emptyParsed)
	}
}
