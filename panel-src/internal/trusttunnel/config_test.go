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

func TestValidateClientRandomSequencesAndAuthKey(t *testing.T) {
	seqs, err := ValidateClientRandomSequences("abcdef, 0a0b0c/0f0f0f")
	if err != nil {
		t.Fatalf("ValidateClientRandomSequences valid: %v", err)
	}
	if len(seqs) != 2 || seqs[0] != "abcdef" || seqs[1] != "0a0b0c/0f0f0f" {
		t.Fatalf("unexpected sequences: %+v", seqs)
	}

	for _, bad := range []string{
		"abc",                     // odd hex
		"zzzz",                    // non-hex
		"0a0b/0f",                 // mask length mismatch
		strings.Repeat("ab", 33),  // >64 hex chars (33 bytes)
		"0a0b/0f0f/ff",            // too many slashes
	} {
		if _, err := ValidateClientRandomSequences(bad); err == nil {
			t.Fatalf("expected error for invalid sequence %q", bad)
		}
	}

	key, err := ValidateClientRandomAuthKey("00112233445566778899AABBCCDDEEFF")
	if err != nil || key != "00112233445566778899aabbccddeeff" {
		t.Fatalf("ValidateClientRandomAuthKey valid: key=%q err=%v", key, err)
	}
	if _, err := ValidateClientRandomAuthKey("123"); err == nil {
		t.Fatal("expected error for odd-length auth key")
	}
}

func TestRenderRulesTOMLAuthKeyAndMultiPrefixInheritance(t *testing.T) {
	instKey := Instance{
		Id: 1,
		Settings: InboundSettings{
			TLSAuthType:         TLSAuthClientRandomAuthKey,
			ClientRandomAuthKey: "00112233445566778899aabbccddeeff",
		},
		ActiveClients: []ClientSettings{
			{Email: "inherited", Username: "inherited", Password: "p1", Enable: true},
			{Email: "custom-prefix", Username: "custom-prefix", Password: "p2", Enable: true, TLSAuthType: TLSAuthClientRandom, ClientRandomPrefix: "abcdef, 0a0b0c/0f0f0f"},
		},
	}
	rules := RenderRulesTOML(instKey)
	for _, want := range []string{
		`client_random_auth_key = "00112233445566778899aabbccddeeff"`,
		`client_random_prefix = "abcdef"`,
		`client_random_prefix = "0a0b0c/0f0f0f"`,
		`action = "allow"`,
		`action = "deny"`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("rules.toml missing %q:\n%s", want, rules)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(rules), `action = "deny"`) {
		t.Fatalf("rules.toml must end with deny rule:\n%s", rules)
	}

	// Backward compatibility: empty tlsAuthType with populated clientRandomAuthKey infers auth_key
	if got := ResolveTLSAuthType("", "", "00112233445566778899aabbccddeeff"); got != TLSAuthClientRandomAuthKey {
		t.Fatalf("expected inferred client_random_auth_key, got %q", got)
	}
	if got := ResolveTLSAuthType("", "abcdef", ""); got != TLSAuthClientRandom {
		t.Fatalf("expected inferred client_random, got %q", got)
	}
}

func TestRenderVPNTOMLSelectiveProtocolsAndQUICTuning(t *testing.T) {
	allowMig := true
	earlyData := true
	instH2 := Instance{
		Id:   10,
		Port: 28443,
		Settings: InboundSettings{
			ListenProtocolsMode: ListenProtocolsHTTP2Only,
		},
	}
	outH2, err := RenderVPNTOML(instH2, "/etc/x-ui/trusttunnel/instance-10")
	if err != nil {
		t.Fatalf("RenderVPNTOML http2_only: %v", err)
	}
	if !strings.Contains(outH2, "[listen_protocols.http2]") || strings.Contains(outH2, "[listen_protocols.quic]") {
		t.Fatalf("http2_only must include http2 and omit quic:\n%s", outH2)
	}

	instQuic := Instance{
		Id:   11,
		Port: 28445,
		Settings: InboundSettings{
			ListenProtocolsMode:      ListenProtocolsQUICOnly,
			QUICUDPPayloadSize:       1250,
			QUICEnableEarlyData:      &earlyData,
			QUICAllowActiveMigration: &allowMig,
		},
	}
	outQuic, err := RenderVPNTOML(instQuic, "/etc/x-ui/trusttunnel/instance-11")
	if err != nil {
		t.Fatalf("RenderVPNTOML quic_only: %v", err)
	}
	if strings.Contains(outQuic, "[listen_protocols.http2]") {
		t.Fatalf("quic_only must omit http2:\n%s", outQuic)
	}
	if !strings.Contains(outQuic, "[listen_protocols.http1]") {
		t.Fatalf("quic_only must retain [listen_protocols.http1] for endpoint v1.3.1 compatibility:\n%s", outQuic)
	}
	for _, want := range []string{
		"recv_udp_payload_size = 1250",
		"send_udp_payload_size = 1250",
		"disable_active_migration = false",
		"enable_early_data = true",
	} {
		if !strings.Contains(outQuic, want) {
			t.Fatalf("quic_only missing %q:\n%s", want, outQuic)
		}
	}
}

func TestRenderHostsTOMLMultiAndSelfSignedSANReissue(t *testing.T) {
	hosts, err := RenderHostsTOML("vpn.example.com", "/etc/x-ui/tt/server.crt", "/etc/x-ui/tt/server.key", "cdn.example.com", "vpn.example.com")
	if err != nil {
		t.Fatalf("RenderHostsTOML: %v", err)
	}
	if strings.Count(hosts, "[[main_hosts]]") != 2 {
		t.Fatalf("expected 2 deduplicated main_hosts entries:\n%s", hosts)
	}
	if !strings.Contains(hosts, `hostname = "cdn.example.com"`) {
		t.Fatalf("missing custom SNI in hosts.toml:\n%s", hosts)
	}

	settings := InboundSettings{
		Hostname:  "vpn.example.com",
		CustomSNI: "cdn.example.com",
		TLSMode:   TLSModeSelfSigned,
	}
	changed, err := EnsureSelfSignedCert(&settings, "vpn.example.com", "cdn.example.com", "198.51.100.10")
	if err != nil || !changed {
		t.Fatalf("EnsureSelfSignedCert initial: changed=%v err=%v", changed, err)
	}
	if !CertCoversHostnames(settings.ServerCert, []string{"vpn.example.com", "cdn.example.com", "198.51.100.10"}) {
		t.Fatal("self-signed cert must cover hostname, customSni, and shareAddr IP")
	}
	// Changing customSni must trigger automatic reissue.
	changed2, err := EnsureSelfSignedCert(&settings, "vpn.example.com", "edge.example.com")
	if err != nil || !changed2 {
		t.Fatalf("expected reissue when customSni changed: changed=%v err=%v", changed2, err)
	}
	if !CertCoversHostnames(settings.ServerCert, []string{"vpn.example.com", "edge.example.com"}) {
		t.Fatal("reissued cert must cover new customSni")
	}
}

func TestClientExportExternalPort443AndMutualExclusionAuthKey(t *testing.T) {
	certPEM, _, err := GenerateSelfSignedCert("vpn.example.com", "tt.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	inst := Instance{
		Id:        20,
		Tag:       "TT-MUX443-H2",
		Remark:    "TT-MUX443-H2",
		Listen:    LoopbackIP(),
		Port:      19445,
		ShareAddr: "vpn.example.com",
		Settings: InboundSettings{
			Hostname:            "vpn.example.com",
			CustomSNI:           "tt.example.com",
			ExternalPort:        443,
			UpstreamProtocol:    UpstreamHTTP2,
			TLSProfile:          TLSProfileSafari,
			AntiDPI:             true,
			TLSAuthType:         TLSAuthClientRandomAuthKey,
			ClientRandomPrefix:  "aabbcc", // must be suppressed in favor of auth_key
			ClientRandomAuthKey: "00112233445566778899aabbccddeeff",
			DNS:                 DefaultDNS,
		},
	}
	client := ClientSettings{
		Email:    "starter-tt-mux",
		Username: "starter-tt-mux",
		Password: "secret-password-443",
		Enable:   true,
	}

	tomlOut, err := RenderClientTOML(inst, client, "vpn.example.com", certPEM)
	if err != nil {
		t.Fatalf("RenderClientTOML: %v", err)
	}
	if !strings.Contains(tomlOut, `addresses = ["vpn.example.com:443"]`) {
		t.Fatalf("expected externalPort 443 in client TOML:\n%s", tomlOut)
	}
	if !strings.Contains(tomlOut, `client_random_auth_key = "00112233445566778899aabbccddeeff"`) {
		t.Fatalf("missing client_random_auth_key in TOML:\n%s", tomlOut)
	}
	if strings.Contains(tomlOut, "client_random_prefix") {
		t.Fatalf("client_random_prefix must be mutually excluded when auth_key is active:\n%s", tomlOut)
	}

	uri, err := BuildClientDeepLink(inst, client, "vpn.example.com", certPEM)
	if err != nil {
		t.Fatalf("BuildClientDeepLink: %v", err)
	}
	dec, err := DecodeDeepLink(uri)
	if err != nil {
		t.Fatalf("DecodeDeepLink: %v", err)
	}
	if len(dec.Addresses) != 1 || dec.Addresses[0] != "vpn.example.com:443" {
		t.Fatalf("expected externalPort 443 in deep link, got %+v", dec.Addresses)
	}
	if dec.ClientRandomAuthKey != "00112233445566778899aabbccddeeff" || dec.ClientRandomPrefix != "" {
		t.Fatalf("expected mutually exclusive auth_key in deep link: key=%q prefix=%q", dec.ClientRandomAuthKey, dec.ClientRandomPrefix)
	}
	if dec.CustomSNI != "tt.example.com" || len(dec.CertificateDER) == 0 {
		t.Fatalf("expected customSNI and pinned DER cert in deep link: sni=%q derLen=%d", dec.CustomSNI, len(dec.CertificateDER))
	}
}
