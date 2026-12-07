package trusttunnel

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	certValidityYears = 10
)

func GenerateClientPassword() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("trusttunnel: generate password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func GenerateClientRandomAuthKey() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("trusttunnel: generate client_random_auth_key: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func GenerateClientRandomPrefixMask() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("trusttunnel: generate client_random_prefix: %w", err)
	}
	return hex.EncodeToString(buf) + "/0f0f0f0f0f0f0f0f", nil
}

func ValidatePEMKeyPair(certPEM, keyPEM string) error {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return fmt.Errorf("trusttunnel: both certificate and private key PEM are required")
	}
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return fmt.Errorf("trusttunnel: invalid PEM key pair: %w", err)
	}
	return nil
}

func parseLeafCertFromPEM(certPEM string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("trusttunnel: no CERTIFICATE block found")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func IsSelfSignedPEM(certPEM string) bool {
	cert, err := parseLeafCertFromPEM(certPEM)
	if err != nil {
		return false
	}
	if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return true
	}
	return cert.CheckSignatureFrom(cert) == nil
}

func dedupeHostnames(primary string, extras ...string) []string {
	out := make([]string, 0, 1+len(extras))
	seen := make(map[string]struct{})
	add := func(raw string) {
		clean := strings.Trim(strings.TrimSpace(raw), "[]")
		if clean == "" {
			return
		}
		key := strings.ToLower(clean)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, clean)
	}
	add(primary)
	for _, e := range extras {
		add(e)
	}
	return out
}

func CertCoversHostnames(certPEM string, hostnames []string) bool {
	cert, err := parseLeafCertFromPEM(certPEM)
	if err != nil {
		return false
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return false
	}
	// Self-signed certs pinned in TrustTunnel clients (OpenSSL X509_STORE) must be CA:TRUE with KeyUsageCertSign.
	if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return false
		}
	}
	for _, h := range hostnames {
		clean := strings.Trim(strings.TrimSpace(h), "[]")
		if clean == "" {
			continue
		}
		if err := cert.VerifyHostname(clean); err != nil {
			return false
		}
	}
	return true
}

func EnsureSelfSignedCert(settings *InboundSettings, hostname string, extraSANs ...string) (bool, error) {
	if settings == nil {
		return false, fmt.Errorf("trusttunnel: nil settings")
	}
	required := dedupeHostnames(hostname, extraSANs...)
	if strings.TrimSpace(settings.ServerCert) != "" && strings.TrimSpace(settings.ServerKey) != "" {
		if ValidatePEMKeyPair(settings.ServerCert, settings.ServerKey) == nil && CertCoversHostnames(settings.ServerCert, required) {
			return false, nil
		}
	}
	certPEM, keyPEM, err := GenerateSelfSignedCert(hostname, extraSANs...)
	if err != nil {
		return false, err
	}
	settings.ServerCert = certPEM
	settings.ServerKey = keyPEM
	return true, nil
}

func GenerateSelfSignedCert(hostname string, extraSANs ...string) (certPEM, keyPEM string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("trusttunnel: generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", fmt.Errorf("trusttunnel: generate serial: %w", err)
	}

	sans := dedupeHostnames(hostname, extraSANs...)
	cn := "trusttunnel.local"
	if len(sans) > 0 {
		cn = sans[0]
	} else {
		sans = []string{cn}
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"3x-ui TrustTunnel"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(certValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", fmt.Errorf("trusttunnel: create self-signed cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("trusttunnel: marshal ec key: %w", err)
	}

	certBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBlock), string(keyBlock), nil
}

func PEMChainToDER(pemData string) ([]byte, error) {
	rest := []byte(strings.TrimSpace(pemData))
	if len(rest) == 0 {
		return nil, nil
	}
	var out []byte
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" && len(blk.Bytes) > 0 {
			out = append(out, blk.Bytes...)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("trusttunnel: no CERTIFICATE blocks in PEM")
	}
	return out, nil
}

// FindACMECertificate looks for a valid Let's Encrypt certificate pair in acmeDir.
func FindACMECertificate(acmeDir, hostname string) (certPath, keyPath string, ok bool) {
	dir := strings.TrimSpace(acmeDir)
	if dir == "" {
		dir = DefaultACMEDir
	}
	candidates := [][2]string{
		{filepath.Join(dir, "config", "live", "3xui-preview", "fullchain.pem"), filepath.Join(dir, "config", "live", "3xui-preview", "privkey.pem")},
		{filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")},
		{filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")},
	}
	host := strings.Trim(strings.TrimSpace(hostname), "[]")
	if host != "" && !strings.ContainsAny(host, `/\`) {
		candidates = append([][2]string{
			{filepath.Join(dir, "config", "live", host, "fullchain.pem"), filepath.Join(dir, "config", "live", host, "privkey.pem")},
			{filepath.Join(dir, host, "fullchain.pem"), filepath.Join(dir, host, "privkey.pem")},
			{filepath.Join(dir, "live", host, "fullchain.pem"), filepath.Join(dir, "live", host, "privkey.pem")},
		}, candidates...)
	}
	for _, pair := range candidates {
		if fileReadableNonEmpty(pair[0]) && fileReadableNonEmpty(pair[1]) {
			if certValidForHost(pair[0], host) {
				return pair[0], pair[1], true
			}
		}
	}
	return "", "", false
}

func fileReadableNonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

func certValidForHost(certPath, hostname string) bool {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return false
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return false
	}
	host := strings.Trim(strings.TrimSpace(hostname), "[]")
	if host == "" {
		return true
	}
	if err := cert.VerifyHostname(host); err != nil {
		return false
	}
	return true
}

// ResolveServerTLS decides whether an instance uses external certificate files
// (ACME or custom file paths) or panel-managed inline PEM files written to
// instance-<id>/server.{crt,key} (self-signed or custom-pem).
func ResolveServerTLS(settings *InboundSettings, hostname, acmeDir string, extraSANs ...string) (certPath, keyPath string, useInlineFiles bool, err error) {
	if settings == nil {
		return "", "", false, fmt.Errorf("trusttunnel: nil settings")
	}
	mode := NormalizeTLSMode(settings.TLSMode)
	if mode == TLSModeCustomPEM {
		if err := ValidatePEMKeyPair(settings.ServerCert, settings.ServerKey); err != nil {
			return "", "", false, err
		}
		return "", "", true, nil
	}
	if mode == TLSModeCustom {
		if fileReadableNonEmpty(settings.CertPath) && fileReadableNonEmpty(settings.KeyPath) {
			return settings.CertPath, settings.KeyPath, false, nil
		}
		return "", "", false, fmt.Errorf("trusttunnel: custom TLS certificate files not found")
	}
	if mode == TLSModeAuto || mode == TLSModeACME {
		if settings.CertPath != "" && settings.KeyPath != "" && fileReadableNonEmpty(settings.CertPath) && fileReadableNonEmpty(settings.KeyPath) {
			return settings.CertPath, settings.KeyPath, false, nil
		}
		if cp, kp, ok := FindACMECertificate(acmeDir, hostname); ok {
			return cp, kp, false, nil
		}
		if mode == TLSModeACME {
			return "", "", false, fmt.Errorf("trusttunnel: ACME certificate not found in %s for %q", acmeDir, hostname)
		}
	}
	if _, err := EnsureSelfSignedCert(settings, hostname, extraSANs...); err != nil {
		return "", "", false, err
	}
	return "", "", true, nil
}

// ResolveClientEmbedCertPEM returns the certificate PEM that must be embedded
// into client deep links (TagCertificate = 0x08) and .toml profiles (with
// skip_verification = false). Public CA / ACME certificates return "".
func ResolveClientEmbedCertPEM(settings *InboundSettings, hostname, acmeDir string, extraSANs ...string) string {
	if settings == nil {
		return ""
	}
	mode := NormalizeTLSMode(settings.TLSMode)
	switch mode {
	case TLSModeSelfSigned:
		_, _ = EnsureSelfSignedCert(settings, hostname, extraSANs...)
		return strings.TrimSpace(settings.ServerCert)
	case TLSModeCustomPEM:
		if IsSelfSignedPEM(settings.ServerCert) {
			return strings.TrimSpace(settings.ServerCert)
		}
		return ""
	case TLSModeCustom:
		if fileReadableNonEmpty(settings.CertPath) {
			if raw, err := os.ReadFile(settings.CertPath); err == nil && IsSelfSignedPEM(string(raw)) {
				return strings.TrimSpace(string(raw))
			}
		}
		return ""
	default:
		certPath, _, useInline, err := ResolveServerTLS(settings, hostname, acmeDir, extraSANs...)
		if err != nil {
			return ""
		}
		if useInline {
			return strings.TrimSpace(settings.ServerCert)
		}
		if certPath != "" {
			if raw, rErr := os.ReadFile(certPath); rErr == nil && IsSelfSignedPEM(string(raw)) {
				return strings.TrimSpace(string(raw))
			}
		}
		return ""
	}
}
