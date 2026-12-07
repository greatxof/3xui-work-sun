package trusttunnel

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVarIntRoundTrip(t *testing.T) {
	values := []uint64{0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824, 4611686018427387903}
	for _, want := range values {
		enc, err := AppendVarInt(nil, want)
		if err != nil {
			t.Fatalf("AppendVarInt(%d): %v", want, err)
		}
		got, n, err := ReadVarInt(enc)
		if err != nil {
			t.Fatalf("ReadVarInt(%d): %v", want, err)
		}
		if got != want || n != len(enc) {
			t.Fatalf("varint mismatch: want=%d got=%d len=%d n=%d", want, got, len(enc), n)
		}
	}
}

func TestDeepLinkRoundTripAllTags(t *testing.T) {
	certPEM, _, err := GenerateSelfSignedCert("vpn.example.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	certDER, err := PEMChainToDER(certPEM)
	if err != nil {
		t.Fatalf("PEMChainToDER: %v", err)
	}

	want := DeepLinkConfig{
		Version:             2,
		Hostname:            "vpn.example.com",
		Addresses:           []string{"198.51.100.10:28443", "[2001:db8::10]:28444"},
		CustomSNI:           "cdn.example.com",
		HasIPv6:             true,
		Username:            "alice",
		Password:            "s3cure-Pass_123!",
		SkipVerification:    false,
		CertificateDER:      certDER,
		UpstreamProtocol:    UpstreamHTTP3,
		AntiDPI:             true,
		ClientRandomPrefix:  "a0b0/f0f0",
		Name:                "TrustTunnel EU",
		DNSUpstreams:        []string{"tls://dns.example.com", "https://dns.example.com/dns-query"},
		ClientRandomAuthKey: "00112233445566778899aabbccddeeff",
		TLSProfile:          TLSProfileFirefox,
	}

	uri, err := EncodeDeepLink(want)
	if err != nil {
		t.Fatalf("EncodeDeepLink: %v", err)
	}
	if !strings.HasPrefix(uri, DeepLinkPrefix) {
		t.Fatalf("missing tt://? prefix: %s", uri)
	}
	if strings.Contains(uri, "=") {
		t.Fatalf("base64url must omit padding: %s", uri)
	}

	got, err := DecodeDeepLink(uri)
	if err != nil {
		t.Fatalf("DecodeDeepLink: %v", err)
	}
	if got.Version != want.Version ||
		got.Hostname != want.Hostname ||
		got.CustomSNI != want.CustomSNI ||
		got.HasIPv6 != want.HasIPv6 ||
		got.Username != want.Username ||
		got.Password != want.Password ||
		got.UpstreamProtocol != want.UpstreamProtocol ||
		got.AntiDPI != want.AntiDPI ||
		got.ClientRandomPrefix != want.ClientRandomPrefix ||
		got.Name != want.Name ||
		got.ClientRandomAuthKey != want.ClientRandomAuthKey ||
		got.TLSProfile != want.TLSProfile {
		t.Fatalf("decoded mismatch:\nwant: %+v\ngot:  %+v", want, got)
	}
	if !bytes.Equal(got.CertificateDER, want.CertificateDER) {
		t.Fatalf("certificate DER mismatch: want %d bytes, got %d", len(want.CertificateDER), len(got.CertificateDER))
	}
	if len(got.Addresses) != 2 || got.Addresses[0] != want.Addresses[0] || got.Addresses[1] != want.Addresses[1] {
		t.Fatalf("addresses mismatch: %+v", got.Addresses)
	}
	if len(got.DNSUpstreams) != 2 || got.DNSUpstreams[0] != want.DNSUpstreams[0] || got.DNSUpstreams[1] != want.DNSUpstreams[1] {
		t.Fatalf("dns_upstreams mismatch: %+v", got.DNSUpstreams)
	}
}

func TestDeepLinkRejectsInvalidTLSProfileAndUnknownVersion(t *testing.T) {
	// Construct a payload with string-form tls_profile (rejected per DEEP_LINK.md)
	var buf []byte
	buf, _ = appendTLV(buf, TagVersion, []byte{2})
	buf, _ = appendTLV(buf, TagHostname, []byte("vpn.example.com"))
	buf, _ = appendTLV(buf, TagAddresses, []byte("198.51.100.10:28443"))
	buf, _ = appendTLV(buf, TagUsername, []byte("u"))
	buf, _ = appendTLV(buf, TagPassword, []byte("p"))
	buf, _ = appendTLV(buf, TagTLSProfile, []byte("chrome"))

	badURI := DeepLinkPrefix + base64.RawURLEncoding.EncodeToString(buf)
	if _, err := DecodeDeepLink(badURI); err == nil {
		t.Fatal("expected error for string-form tls_profile tag")
	}

	// Unknown future version 9 must be rejected.
	var vBuf []byte
	vBuf, _ = appendTLV(vBuf, TagVersion, []byte{9})
	vBuf, _ = appendTLV(vBuf, TagHostname, []byte("vpn.example.com"))
	vBuf, _ = appendTLV(vBuf, TagAddresses, []byte("198.51.100.10:28443"))
	vBuf, _ = appendTLV(vBuf, TagUsername, []byte("u"))
	vBuf, _ = appendTLV(vBuf, TagPassword, []byte("p"))
	if _, err := DecodeDeepLink(DeepLinkPrefix + base64.RawURLEncoding.EncodeToString(vBuf)); err == nil {
		t.Fatal("expected error for unsupported version 9")
	}
}

func TestDeepLinkIgnoresUnknownForwardCompatTag(t *testing.T) {
	var buf []byte
	buf, _ = appendTLV(buf, TagVersion, []byte{1})
	buf, _ = appendTLV(buf, TagHostname, []byte("vpn.example.com"))
	buf, _ = appendTLV(buf, TagAddresses, []byte("198.51.100.10:28443"))
	buf, _ = appendTLV(buf, TagUsername, []byte("u"))
	buf, _ = appendTLV(buf, TagPassword, []byte("p"))
	buf, _ = appendTLV(buf, 0x2F, []byte("future-ext"))

	cfg, err := DecodeDeepLink(DeepLinkPrefix + base64.RawURLEncoding.EncodeToString(buf))
	if err != nil {
		t.Fatalf("unexpected error with unknown tag: %v", err)
	}
	if cfg.Version != 1 || cfg.Hostname != "vpn.example.com" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}
