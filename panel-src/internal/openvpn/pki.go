package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	certValidityYears     = 10
	staticKeySizeBytes    = 256
	staticKeyLineBytes    = 16
	pemBlockCert          = "CERTIFICATE"
	pemBlockCRL           = "X509 CRL"
	pemBlockECKey         = "EC PRIVATE KEY"
	pemBlockOpenVPNStatic = "OpenVPN Static key V1"
	serialBitSize         = 128
)

var serialMax = new(big.Int).Lsh(big.NewInt(1), serialBitSize)

type PKIBundle struct {
	CACert     string
	CAKey      string
	ServerCert string
	ServerKey  string
	TLSKey     string
	CRLPem     string
}

func randomSerial() (*big.Int, error) {
	for range 8 {
		n, err := rand.Int(rand.Reader, serialMax)
		if err != nil {
			return nil, err
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
	return nil, errors.New("openvpn: failed to generate non-zero serial")
}

func encodeECKeyPEM(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: pemBlockECKey, Bytes: der})), nil
}

func encodeCertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: pemBlockCert, Bytes: der}))
}

func ParseCertPEM(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, errors.New("openvpn: invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func ParseECKeyPEM(keyPEM string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("openvpn: invalid EC key PEM")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	pkcs8Key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := pkcs8Key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("openvpn: key is not ECDSA")
	}
	return ecKey, nil
}

func GenerateStaticTLSKey() (string, error) {
	buf := make([]byte, staticKeySizeBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("openvpn: generate tls key: %w", err)
	}
	var b strings.Builder
	b.WriteString("#\n# 2048 bit OpenVPN static key\n#\n")
	b.WriteString("-----BEGIN " + pemBlockOpenVPNStatic + "-----\n")
	for offset := 0; offset < len(buf); offset += staticKeyLineBytes {
		b.WriteString(hex.EncodeToString(buf[offset : offset+staticKeyLineBytes]))
		b.WriteByte('\n')
	}
	b.WriteString("-----END " + pemBlockOpenVPNStatic + "-----\n")
	return b.String(), nil
}

func GeneratePKI(commonName string) (PKIBundle, error) {
	var bundle PKIBundle
	cn := strings.TrimSpace(commonName)
	if cn == "" {
		cn = "x-ui-openvpn"
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return bundle, fmt.Errorf("openvpn: generate CA key: %w", err)
	}
	caSerial, err := randomSerial()
	if err != nil {
		return bundle, err
	}
	now := time.Now().UTC()
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.AddDate(certValidityYears, 0, 0)

	caTemplate := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: cn + "-ca", Organization: []string{"3x-ui OpenVPN"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return bundle, fmt.Errorf("openvpn: create CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return bundle, err
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return bundle, fmt.Errorf("openvpn: generate server key: %w", err)
	}
	srvSerial, err := randomSerial()
	if err != nil {
		return bundle, err
	}
	srvTemplate := &x509.Certificate{
		SerialNumber:          srvSerial,
		Subject:               pkix.Name{CommonName: cn + "-server", Organization: []string{"3x-ui OpenVPN"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTemplate, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return bundle, fmt.Errorf("openvpn: create server cert: %w", err)
	}

	bundle.CACert = encodeCertPEM(caDER)
	if bundle.CAKey, err = encodeECKeyPEM(caKey); err != nil {
		return bundle, err
	}
	bundle.ServerCert = encodeCertPEM(srvDER)
	if bundle.ServerKey, err = encodeECKeyPEM(srvKey); err != nil {
		return bundle, err
	}
	if bundle.TLSKey, err = GenerateStaticTLSKey(); err != nil {
		return bundle, err
	}
	if bundle.CRLPem, err = BuildCRL(bundle.CACert, bundle.CAKey, nil); err != nil {
		return bundle, err
	}
	return bundle, nil
}

func GenerateClientCert(caCertPEM, caKeyPEM, commonName string) (serialHex, certPEM, keyPEM string, err error) {
	caCert, err := ParseCertPEM(caCertPEM)
	if err != nil {
		return "", "", "", err
	}
	caKey, err := ParseECKeyPEM(caKeyPEM)
	if err != nil {
		return "", "", "", err
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", fmt.Errorf("openvpn: generate client key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return "", "", "", err
	}
	cn := strings.TrimSpace(commonName)
	if cn == "" {
		cn = "client-" + serial.Text(16)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"3x-ui OpenVPN"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(certValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", fmt.Errorf("openvpn: create client cert: %w", err)
	}
	keyOut, err := encodeECKeyPEM(clientKey)
	if err != nil {
		return "", "", "", err
	}
	return strings.ToLower(serial.Text(16)), encodeCertPEM(certDER), keyOut, nil
}

func BuildCRL(caCertPEM, caKeyPEM string, revokedSerials []string) (string, error) {
	caCert, err := ParseCertPEM(caCertPEM)
	if err != nil {
		return "", err
	}
	caKey, err := ParseECKeyPEM(caKeyPEM)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	unique := DedupeSerials(revokedSerials)
	entries := make([]x509.RevocationListEntry, 0, len(unique))
	for _, s := range unique {
		sn, ok := new(big.Int).SetString(s, 16)
		if !ok || sn.Sign() <= 0 {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   sn,
			RevocationTime: now,
		})
	}
	tmpl := &x509.RevocationList{
		Number:                    big.NewInt(now.UnixNano()),
		ThisUpdate:                now.Add(-1 * time.Minute),
		NextUpdate:                now.AddDate(certValidityYears, 0, 0),
		RevokedCertificateEntries: entries,
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, tmpl, caCert, caKey)
	if err != nil {
		return "", fmt.Errorf("openvpn: create CRL: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: pemBlockCRL, Bytes: crlDER})), nil
}

func EnsureInboundPKI(settings *InboundSettings, commonName string) (bool, error) {
	if settings == nil {
		return false, errors.New("openvpn: nil settings")
	}
	NormalizeSettings(settings)
	if _, _, err := ValidateSubnetCIDR(settings.Subnet); err != nil {
		return false, err
	}

	changed := false
	if settings.CACert == "" || settings.CAKey == "" || settings.ServerCert == "" || settings.ServerKey == "" || settings.TLSKey == "" {
		bundle, err := GeneratePKI(commonName)
		if err != nil {
			return false, err
		}
		settings.CACert = bundle.CACert
		settings.CAKey = bundle.CAKey
		settings.ServerCert = bundle.ServerCert
		settings.ServerKey = bundle.ServerKey
		settings.TLSKey = bundle.TLSKey
		settings.CRLPem = bundle.CRLPem
		changed = true
	}

	revoked := append([]string(nil), settings.RevokedSerials...)
	for i := range settings.Clients {
		c := &settings.Clients[i]
		if c.Cert == "" || c.Key == "" || c.Serial == "" {
			serial, certPEM, keyPEM, err := GenerateClientCert(settings.CACert, settings.CAKey, c.Email)
			if err != nil {
				return false, err
			}
			c.Serial = serial
			c.Cert = certPEM
			c.Key = keyPEM
			changed = true
		}
		if !c.Enable && c.Serial != "" {
			revoked = append(revoked, c.Serial)
		}
	}

	if settings.CRLPem == "" || changed {
		crlPEM, err := BuildCRL(settings.CACert, settings.CAKey, revoked)
		if err != nil {
			return false, err
		}
		settings.CRLPem = crlPEM
		changed = true
	}
	return changed, nil
}
