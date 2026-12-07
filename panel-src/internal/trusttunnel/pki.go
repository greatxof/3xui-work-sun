package trusttunnel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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

func EnsureSelfSignedCert(settings *InboundSettings, hostname string) (bool, error) {
	if settings == nil {
		return false, fmt.Errorf("trusttunnel: nil settings")
	}
	if strings.TrimSpace(settings.ServerCert) != "" && strings.TrimSpace(settings.ServerKey) != "" {
		return false, nil
	}
	certPEM, keyPEM, err := GenerateSelfSignedCert(hostname)
	if err != nil {
		return false, err
	}
	settings.ServerCert = certPEM
	settings.ServerKey = keyPEM
	return true, nil
}

func GenerateSelfSignedCert(hostname string) (certPEM, keyPEM string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("trusttunnel: generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", fmt.Errorf("trusttunnel: generate serial: %w", err)
	}

	cn := strings.Trim(strings.TrimSpace(hostname), "[]")
	if cn == "" {
		cn = "trusttunnel.local"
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
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(cn); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{cn}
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

// ResolveServerTLS decides whether an instance uses an existing ACME/custom certificate
// (not embedded in deep links) or a panel-managed self-signed ECDSA P-256 certificate
// (embedded in deep links and client TOML).
func ResolveServerTLS(settings *InboundSettings, hostname, acmeDir string) (certPath, keyPath string, isSelfSigned bool, err error) {
	if settings == nil {
		return "", "", false, fmt.Errorf("trusttunnel: nil settings")
	}
	mode := NormalizeTLSMode(settings.TLSMode)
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
	if _, err := EnsureSelfSignedCert(settings, hostname); err != nil {
		return "", "", false, err
	}
	return "", "", true, nil
}
