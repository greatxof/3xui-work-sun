package openvpn

import (
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestGeneratePKIAndClientCertAndCRL(t *testing.T) {
	bundle, err := GeneratePKI("node-01-ovpn")
	if err != nil {
		t.Fatalf("GeneratePKI failed: %v", err)
	}

	caCert, err := ParseCertPEM(bundle.CACert)
	if err != nil {
		t.Fatalf("ParseCertPEM(CA) failed: %v", err)
	}
	if !caCert.IsCA {
		t.Fatal("expected CA certificate IsCA=true")
	}
	if _, err := ParseECKeyPEM(bundle.CAKey); err != nil {
		t.Fatalf("ParseECKeyPEM(CA) failed: %v", err)
	}

	srvCert, err := ParseCertPEM(bundle.ServerCert)
	if err != nil {
		t.Fatalf("ParseCertPEM(server) failed: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := srvCert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("server cert failed CA+ServerAuth verification: %v", err)
	}

	if !strings.Contains(bundle.TLSKey, "-----BEGIN OpenVPN Static key V1-----") {
		t.Fatal("missing OpenVPN Static key V1 header")
	}

	serialHex, clientCertPEM, clientKeyPEM, err := GenerateClientCert(bundle.CACert, bundle.CAKey, "alice@example.com")
	if err != nil {
		t.Fatalf("GenerateClientCert failed: %v", err)
	}
	if serialHex == "" {
		t.Fatal("expected non-empty serialHex")
	}
	clientCert, err := ParseCertPEM(clientCertPEM)
	if err != nil {
		t.Fatalf("ParseCertPEM(client) failed: %v", err)
	}
	if clientCert.Subject.CommonName != "alice@example.com" {
		t.Fatalf("client CN = %q, want alice@example.com", clientCert.Subject.CommonName)
	}
	if _, err := ParseECKeyPEM(clientKeyPEM); err != nil {
		t.Fatalf("ParseECKeyPEM(client) failed: %v", err)
	}
	if _, err := clientCert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("client cert failed CA+ClientAuth verification: %v", err)
	}

	// Verify initial empty CRL + NextUpdate +10y
	crlBlock, _ := pem.Decode([]byte(bundle.CRLPem))
	if crlBlock == nil {
		t.Fatal("failed to decode initial CRL PEM")
	}
	crl, err := x509.ParseRevocationList(crlBlock.Bytes)
	if err != nil {
		t.Fatalf("ParseRevocationList failed: %v", err)
	}
	if err := crl.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("CRL signature invalid: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 0 {
		t.Fatalf("expected 0 revoked entries in initial CRL, got %d", len(crl.RevokedCertificateEntries))
	}
	if crl.NextUpdate.Before(time.Now().UTC().AddDate(9, 0, 0)) {
		t.Fatalf("expected CRL NextUpdate ~10 years ahead, got %v", crl.NextUpdate)
	}

	// Revoke client serial and verify CRL contains it
	revokedPEM, err := BuildCRL(bundle.CACert, bundle.CAKey, []string{serialHex, serialHex})
	if err != nil {
		t.Fatalf("BuildCRL(revoked) failed: %v", err)
	}
	revBlock, _ := pem.Decode([]byte(revokedPEM))
	if revBlock == nil {
		t.Fatal("failed to decode revoked CRL PEM")
	}
	revCRL, err := x509.ParseRevocationList(revBlock.Bytes)
	if err != nil {
		t.Fatalf("ParseRevocationList(revoked) failed: %v", err)
	}
	if err := revCRL.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("revoked CRL signature invalid: %v", err)
	}
	if len(revCRL.RevokedCertificateEntries) != 1 {
		t.Fatalf("expected 1 deduped revoked entry, got %d", len(revCRL.RevokedCertificateEntries))
	}
	wantSN, _ := new(big.Int).SetString(serialHex, 16)
	if revCRL.RevokedCertificateEntries[0].SerialNumber.Cmp(wantSN) != 0 {
		t.Fatalf("CRL serial = %x, want %x", revCRL.RevokedCertificateEntries[0].SerialNumber, wantSN)
	}
}
