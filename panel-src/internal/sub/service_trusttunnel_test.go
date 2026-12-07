package sub

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
)

func TestTrustTunnelSubscriptionIPv4AndIPv6Profiles(t *testing.T) {
	initSubOpenVPNTestDB(t)
	db := database.GetDB()

	certPEM, keyPEM, err := trusttunnel.GenerateSelfSignedCert("vpn.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	makeSettings := func(email, subID string) string {
		s := trusttunnel.InboundSettings{
			Hostname:         "vpn.example.com",
			UpstreamProtocol: trusttunnel.UpstreamHTTP3,
			TLSProfile:       trusttunnel.TLSProfileChrome,
			TLSMode:          trusttunnel.TLSModeSelfSigned,
			ServerCert:       certPEM,
			ServerKey:        keyPEM,
			Clients: []trusttunnel.ClientSettings{
				{
					ID:       email,
					Email:    email,
					Username: email,
					Password: "secret-password-123",
					Enable:   true,
					SubID:    subID,
				},
			},
		}
		b, _ := json.Marshal(s)
		return string(b)
	}

	ib4 := &model.Inbound{
		UserId:            1,
		Enable:            true,
		Protocol:          model.TrustTunnel,
		Port:              28443,
		Tag:               "tt-28443",
		Remark:            "TrustTunnel",
		ShareAddrStrategy: "custom",
		ShareAddr:         "vpn.example.com",
		Settings:          makeSettings("starter-trusttunnel", "subtt001"),
	}
	if err := db.Create(ib4).Error; err != nil {
		t.Fatalf("create ipv4 tt inbound: %v", err)
	}

	ib6 := &model.Inbound{
		UserId:            1,
		Enable:            true,
		Protocol:          model.TrustTunnel,
		Listen:            "2001:db8::10",
		Port:              28444,
		Tag:               "TRUSTTUNNEL-IPV6",
		Remark:            "TrustTunnel [IPv6]",
		ShareAddrStrategy: "listen",
		Settings:          makeSettings("starter-trusttunnel-v6", "subtt002"),
	}
	if err := db.Create(ib6).Error; err != nil {
		t.Fatalf("create ipv6 tt inbound: %v", err)
	}

	svc := NewSubService("")

	// Verify IPv4 profile listing & TOML download
	items4, _, _, err := svc.GetTrustTunnelProfiles("subtt001", "https", "sub.example.com", "/sub-test/")
	if err != nil || len(items4) != 1 {
		t.Fatalf("GetTrustTunnelProfiles ipv4: len=%d err=%v", len(items4), err)
	}
	if !strings.HasPrefix(items4[0].DeepLink, "tt://?") {
		t.Fatalf("missing tt://? deep link: %q", items4[0].DeepLink)
	}
	if !strings.HasSuffix(items4[0].DownloadURL, "/sub-test/trusttunnel/subtt001.toml") {
		t.Fatalf("unexpected downloadUrl: %q", items4[0].DownloadURL)
	}
	dec4, err := trusttunnel.DecodeDeepLink(items4[0].DeepLink)
	if err != nil || len(dec4.Addresses) != 1 || dec4.Addresses[0] != "vpn.example.com:28443" {
		t.Fatalf("decoded ipv4 deep link mismatch: %+v err=%v", dec4, err)
	}

	// Verify IPv6 profile bracket formatting [2001:db8::10]:28444
	items6, _, _, err := svc.GetTrustTunnelProfiles("subtt002", "https", "sub.example.com", "/sub-test/")
	if err != nil || len(items6) != 1 {
		t.Fatalf("GetTrustTunnelProfiles ipv6: len=%d err=%v", len(items6), err)
	}
	dec6, err := trusttunnel.DecodeDeepLink(items6[0].DeepLink)
	if err != nil || len(dec6.Addresses) != 1 || dec6.Addresses[0] != "[2001:db8::10]:28444" {
		t.Fatalf("decoded ipv6 deep link must bracket IPv6: %+v err=%v", dec6, err)
	}
	_, toml6, status, err := svc.ResolveTrustTunnelProfile("subtt002", "sub.example.com")
	if err != nil || status != http.StatusOK {
		t.Fatalf("ResolveTrustTunnelProfile ipv6: status=%d err=%v", status, err)
	}
	if !strings.Contains(toml6, `addresses = ["[2001:db8::10]:28444"]`) {
		t.Fatalf("IPv6 TOML missing bracketed address:\n%s", toml6)
	}
}
