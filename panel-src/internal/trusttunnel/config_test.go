package trusttunnel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderVPNTOMLAndSSRFProtection(t *testing.T) {
	hasV6 := true
	inst := Instance{
		Id:     7,
		Tag:    "tt-28443",
		Listen: "",
		Port:   28443,
		Enable: true,
		Settings: InboundSettings{
			Hostname:         "vpn.example.com",
			UpstreamProtocol: UpstreamHTTP3,
			HasIPv6:          &hasV6,
		},
	}

	out, err := RenderVPNTOML(inst, "/etc/x-ui/trusttunnel/instance-7")
	if err != nil {
		t.Fatalf("RenderVPNTOML: %v", err)
	}
	for _, want := range []string{
		`listen_address = "0.0.0.0:28443"`,
		`allow_private_network_connections = false`,
		`per_client_metrics = true`,
		`address = "127.0.0.1:19877"`,
		`credentials_file = "/etc/x-ui/trusttunnel/instance-7/credentials.toml"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("vpn.toml missing %q:\n%s", want, out)
		}
	}
}

func TestRenderVPNTOMLIPv6Bind(t *testing.T) {
	inst := Instance{
		Id:     13,
		Tag:    "TRUSTTUNNEL-IPV6",
		Listen: "2001:db8::10",
		Port:   28444,
		Enable: true,
	}
	out, err := RenderVPNTOML(inst, "/etc/x-ui/trusttunnel/instance-13")
	if err != nil {
		t.Fatalf("RenderVPNTOML IPv6: %v", err)
	}
	if !strings.Contains(out, `listen_address = "[2001:db8::10]:28444"`) {
		t.Fatalf("expected bracketed IPv6 listen_address:\n%s", out)
	}
}

func TestRenderCredentialsTOMLPreventsInjection(t *testing.T) {
	malicious := ClientSettings{
		Email:    "evil",
		Username: "bob\"\n[[client]]\nusername = \"admin",
		Password: "pw\\\"\r\nallow_private_network_connections = true",
		Enable:   true,
	}
	disabled := ClientSettings{
		Email:    "disabled",
		Username: "disabled",
		Password: "secret",
		Enable:   false,
	}
	out := RenderCredentialsTOML([]ClientSettings{malicious, disabled})
	if strings.Contains(out, "disabled") {
		t.Fatalf("disabled client leaked into credentials.toml:\n%s", out)
	}
	if strings.Count(out, "\n[[client]]\n") != 1 {
		t.Fatalf("TOML injection broke [[client]] header count:\n%s", out)
	}
	if strings.Contains(out, "\nallow_private_network_connections") {
		t.Fatalf("TOML injection produced raw key line:\n%s", out)
	}
}

func TestClientTOMLAndDeepLinkSelfSignedVsACME(t *testing.T) {
	certPEM, _, err := GenerateSelfSignedCert("vpn.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	inst := Instance{
		Id:     5,
		Tag:    "tt-28443",
		Remark: "TrustTunnel",
		Port:   28443,
		Settings: InboundSettings{
			Hostname:         "vpn.example.com",
			UpstreamProtocol: UpstreamHTTP2,
			TLSProfile:       TLSProfileSafari,
			DNS:              DefaultDNS,
		},
	}
	client := ClientSettings{
		Email:    "starter-trusttunnel",
		Username: "starter-trusttunnel",
		Password: "test-password-123",
		Enable:   true,
	}

	// Self-signed embeds certificate in both TOML and tt://?
	tomlSelf, err := RenderClientTOML(inst, client, "198.51.100.10", certPEM)
	if err != nil {
		t.Fatalf("RenderClientTOML self-signed: %v", err)
	}
	if !strings.Contains(tomlSelf, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("expected embedded certificate in self-signed TOML:\n%s", tomlSelf)
	}
	linkSelf, err := BuildClientDeepLink(inst, client, "198.51.100.10", certPEM)
	if err != nil {
		t.Fatalf("BuildClientDeepLink self-signed: %v", err)
	}
	decSelf, err := DecodeDeepLink(linkSelf)
	if err != nil || len(decSelf.CertificateDER) == 0 {
		t.Fatalf("expected DER cert in self-signed deep link, err=%v len=%d", err, len(decSelf.CertificateDER))
	}

	// Public ACME cert omits embedded certificate
	linkACME, err := BuildClientDeepLink(inst, client, "vpn.example.com", "")
	if err != nil {
		t.Fatalf("BuildClientDeepLink ACME: %v", err)
	}
	decACME, err := DecodeDeepLink(linkACME)
	if err != nil || len(decACME.CertificateDER) != 0 {
		t.Fatalf("expected empty DER cert for ACME deep link, err=%v len=%d", err, len(decACME.CertificateDER))
	}
}

func TestFindACMECertificateDiscoversIsolatedCertbotLineage(t *testing.T) {
	tmp := t.TempDir()
	liveDir := filepath.Join(tmp, "config", "live", "3xui-preview")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	certPEM, keyPEM, err := GenerateSelfSignedCert("vpn.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	wantCert := filepath.Join(liveDir, "fullchain.pem")
	wantKey := filepath.Join(liveDir, "privkey.pem")
	if err := os.WriteFile(wantCert, []byte(certPEM), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(wantKey, []byte(keyPEM), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	gotCert, gotKey, ok := FindACMECertificate(tmp, "vpn.example.com")
	if !ok || gotCert != wantCert || gotKey != wantKey {
		t.Fatalf("FindACMECertificate = (%q, %q, %v), want (%q, %q, true)", gotCert, gotKey, ok, wantCert, wantKey)
	}
}
