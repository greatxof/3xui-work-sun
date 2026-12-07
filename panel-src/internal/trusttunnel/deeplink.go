package trusttunnel

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	DeepLinkPrefix     = "tt://?"
	DeepLinkMaxVersion = 2
	DeepLinkVersion    = 2

	TagVersion             uint64 = 0x00
	TagHostname            uint64 = 0x01
	TagAddresses           uint64 = 0x02
	TagCustomSNI           uint64 = 0x03
	TagHasIPv6             uint64 = 0x04
	TagUsername            uint64 = 0x05
	TagPassword            uint64 = 0x06
	TagSkipVerification    uint64 = 0x07
	TagCertificate         uint64 = 0x08
	TagUpstreamProtocol    uint64 = 0x09
	TagAntiDPI             uint64 = 0x0A
	TagClientRandomPrefix  uint64 = 0x0B
	TagName                uint64 = 0x0C
	TagDNSUpstreams        uint64 = 0x0D
	TagSubscriptionURL     uint64 = 0x0E
	TagClientRandomAuthKey uint64 = 0x0F
	TagTLSProfile          uint64 = 0x10

	UpstreamProtoByteHTTP2 byte = 0x01
	UpstreamProtoByteHTTP3 byte = 0x02

	TLSProfileByteChrome       byte = 0x00
	TLSProfileByteChromeCanary byte = 0x01
	TLSProfileByteSafari       byte = 0x02
	TLSProfileByteFirefox      byte = 0x03
	TLSProfileByteOkHTTP       byte = 0x04
	TLSProfileByteOpenSSL      byte = 0x05
	TLSProfileByteBoringSSL    byte = 0x06
)

type DeepLinkConfig struct {
	Version             uint64
	Hostname            string
	Addresses           []string
	CustomSNI           string
	HasIPv6             bool
	Username            string
	Password            string
	SkipVerification    bool
	CertificateDER      []byte
	UpstreamProtocol    string
	AntiDPI             bool
	ClientRandomPrefix  string
	Name                string
	DNSUpstreams        []string
	SubscriptionURL     string
	ClientRandomAuthKey string
	TLSProfile          string
}

// AppendVarInt encodes v using RFC 9000 Section 16 variable-length integer encoding.
func AppendVarInt(dst []byte, v uint64) ([]byte, error) {
	switch {
	case v <= 63:
		return append(dst, byte(v)), nil
	case v <= 16383:
		var buf [2]byte
		binary.BigEndian.PutUint16(buf[:], uint16(v)|0x4000)
		return append(dst, buf[:]...), nil
	case v <= 1073741823:
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(v)|0x80000000)
		return append(dst, buf[:]...), nil
	case v <= 4611686018427387903:
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], v|0xC000000000000000)
		return append(dst, buf[:]...), nil
	default:
		return nil, fmt.Errorf("trusttunnel: varint overflow: %d", v)
	}
}

// ReadVarInt decodes an RFC 9000 Section 16 variable-length integer.
func ReadVarInt(src []byte) (val uint64, n int, err error) {
	if len(src) == 0 {
		return 0, 0, fmt.Errorf("trusttunnel: unexpected EOF reading varint")
	}
	prefix := src[0] >> 6
	size := 1 << prefix
	if len(src) < size {
		return 0, 0, fmt.Errorf("trusttunnel: truncated varint (need %d bytes, have %d)", size, len(src))
	}
	switch size {
	case 1:
		return uint64(src[0] & 0x3F), 1, nil
	case 2:
		return uint64(binary.BigEndian.Uint16(src[:2]) & 0x3FFF), 2, nil
	case 4:
		return uint64(binary.BigEndian.Uint32(src[:4]) & 0x3FFFFFFF), 4, nil
	case 8:
		return binary.BigEndian.Uint64(src[:8]) & 0x3FFFFFFFFFFFFFFF, 8, nil
	default:
		return 0, 0, fmt.Errorf("trusttunnel: invalid varint size %d", size)
	}
}

func appendTLV(dst []byte, tag uint64, value []byte) ([]byte, error) {
	var err error
	dst, err = AppendVarInt(dst, tag)
	if err != nil {
		return nil, err
	}
	dst, err = AppendVarInt(dst, uint64(len(value)))
	if err != nil {
		return nil, err
	}
	return append(dst, value...), nil
}

func tlsProfileToByte(profile string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "", TLSProfileChrome:
		return TLSProfileByteChrome, nil
	case TLSProfileChromeCanary:
		return TLSProfileByteChromeCanary, nil
	case TLSProfileSafari:
		return TLSProfileByteSafari, nil
	case TLSProfileFirefox:
		return TLSProfileByteFirefox, nil
	case TLSProfileOkHTTP:
		return TLSProfileByteOkHTTP, nil
	case TLSProfileOpenSSL:
		return TLSProfileByteOpenSSL, nil
	case TLSProfileBoringSSL:
		return TLSProfileByteBoringSSL, nil
	default:
		return 0, fmt.Errorf("trusttunnel: unknown tls_profile %q", profile)
	}
}

func byteToTLSProfile(b byte) (string, error) {
	switch b {
	case TLSProfileByteChrome:
		return TLSProfileChrome, nil
	case TLSProfileByteChromeCanary:
		return TLSProfileChromeCanary, nil
	case TLSProfileByteSafari:
		return TLSProfileSafari, nil
	case TLSProfileByteFirefox:
		return TLSProfileFirefox, nil
	case TLSProfileByteOkHTTP:
		return TLSProfileOkHTTP, nil
	case TLSProfileByteOpenSSL:
		return TLSProfileOpenSSL, nil
	case TLSProfileByteBoringSSL:
		return TLSProfileBoringSSL, nil
	default:
		return "", fmt.Errorf("trusttunnel: unknown tls_profile byte 0x%02x", b)
	}
}

func EncodeDeepLink(cfg DeepLinkConfig) (string, error) {
	hasSub := strings.TrimSpace(cfg.SubscriptionURL) != ""
	if hasSub && !strings.HasPrefix(cfg.SubscriptionURL, "https://") {
		return "", fmt.Errorf("trusttunnel: subscription_url must start with https://")
	}
	if !hasSub {
		if strings.TrimSpace(cfg.Hostname) == "" || len(cfg.Addresses) == 0 ||
			strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
			return "", fmt.Errorf("trusttunnel: hostname, addresses, username, and password are required")
		}
	}

	version := cfg.Version
	if version == 0 {
		version = DeepLinkVersion
	}
	if version > DeepLinkMaxVersion {
		return "", fmt.Errorf("trusttunnel: unsupported deep link version %d", version)
	}

	var buf []byte
	var err error

	verBytes, err := AppendVarInt(nil, version)
	if err != nil {
		return "", err
	}
	if buf, err = appendTLV(buf, TagVersion, verBytes); err != nil {
		return "", err
	}

	if cfg.Hostname != "" {
		if buf, err = appendTLV(buf, TagHostname, []byte(cfg.Hostname)); err != nil {
			return "", err
		}
	}
	for _, addr := range cfg.Addresses {
		trimmed := strings.TrimSpace(addr)
		if trimmed == "" {
			continue
		}
		if buf, err = appendTLV(buf, TagAddresses, []byte(trimmed)); err != nil {
			return "", err
		}
	}
	if cfg.CustomSNI != "" {
		if buf, err = appendTLV(buf, TagCustomSNI, []byte(cfg.CustomSNI)); err != nil {
			return "", err
		}
	}
	// Default has_ipv6 is true; encode explicitly when false or always for clarity.
	ipv6Byte := byte(0x00)
	if cfg.HasIPv6 {
		ipv6Byte = 0x01
	}
	if buf, err = appendTLV(buf, TagHasIPv6, []byte{ipv6Byte}); err != nil {
		return "", err
	}
	if cfg.Username != "" {
		if buf, err = appendTLV(buf, TagUsername, []byte(cfg.Username)); err != nil {
			return "", err
		}
	}
	if cfg.Password != "" {
		if buf, err = appendTLV(buf, TagPassword, []byte(cfg.Password)); err != nil {
			return "", err
		}
	}
	if cfg.SkipVerification {
		if buf, err = appendTLV(buf, TagSkipVerification, []byte{0x01}); err != nil {
			return "", err
		}
	}
	if len(cfg.CertificateDER) > 0 {
		if buf, err = appendTLV(buf, TagCertificate, cfg.CertificateDER); err != nil {
			return "", err
		}
	}
	protoByte := UpstreamProtoByteHTTP2
	if NormalizeUpstreamProtocol(cfg.UpstreamProtocol) == UpstreamHTTP3 {
		protoByte = UpstreamProtoByteHTTP3
	}
	if buf, err = appendTLV(buf, TagUpstreamProtocol, []byte{protoByte}); err != nil {
		return "", err
	}
	if cfg.AntiDPI {
		if buf, err = appendTLV(buf, TagAntiDPI, []byte{0x01}); err != nil {
			return "", err
		}
	}
	if cfg.ClientRandomPrefix != "" {
		if buf, err = appendTLV(buf, TagClientRandomPrefix, []byte(cfg.ClientRandomPrefix)); err != nil {
			return "", err
		}
	}
	if cfg.Name != "" {
		if buf, err = appendTLV(buf, TagName, []byte(cfg.Name)); err != nil {
			return "", err
		}
	}
	if len(cfg.DNSUpstreams) > 0 {
		var dnsBuf []byte
		for _, d := range cfg.DNSUpstreams {
			trimmed := strings.TrimSpace(d)
			if trimmed == "" {
				continue
			}
			dnsBuf, err = AppendVarInt(dnsBuf, uint64(len(trimmed)))
			if err != nil {
				return "", err
			}
			dnsBuf = append(dnsBuf, trimmed...)
		}
		if len(dnsBuf) > 0 {
			if buf, err = appendTLV(buf, TagDNSUpstreams, dnsBuf); err != nil {
				return "", err
			}
		}
	}
	if hasSub {
		if buf, err = appendTLV(buf, TagSubscriptionURL, []byte(cfg.SubscriptionURL)); err != nil {
			return "", err
		}
	}
	if cfg.ClientRandomAuthKey != "" {
		if buf, err = appendTLV(buf, TagClientRandomAuthKey, []byte(cfg.ClientRandomAuthKey)); err != nil {
			return "", err
		}
	}
	if strings.TrimSpace(cfg.TLSProfile) != "" {
		tpByte, tpErr := tlsProfileToByte(cfg.TLSProfile)
		if tpErr != nil {
			return "", tpErr
		}
		if buf, err = appendTLV(buf, TagTLSProfile, []byte{tpByte}); err != nil {
			return "", err
		}
	}

	return DeepLinkPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

func DecodeDeepLink(uri string) (DeepLinkConfig, error) {
	trimmed := strings.TrimSpace(uri)
	if !strings.HasPrefix(trimmed, DeepLinkPrefix) {
		return DeepLinkConfig{}, fmt.Errorf("trusttunnel: deep link must start with %s", DeepLinkPrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(trimmed, DeepLinkPrefix))
	if err != nil {
		return DeepLinkConfig{}, fmt.Errorf("trusttunnel: base64url decode: %w", err)
	}

	cfg := DeepLinkConfig{
		Version:          0,
		HasIPv6:          true,
		UpstreamProtocol: UpstreamHTTP2,
		TLSProfile:       TLSProfileChrome,
	}

	pos := 0
	for pos < len(raw) {
		tag, n, err := ReadVarInt(raw[pos:])
		if err != nil {
			return DeepLinkConfig{}, fmt.Errorf("trusttunnel: read tag at %d: %w", pos, err)
		}
		pos += n

		length, n, err := ReadVarInt(raw[pos:])
		if err != nil {
			return DeepLinkConfig{}, fmt.Errorf("trusttunnel: read length for tag 0x%x: %w", tag, err)
		}
		pos += n

		if length > uint64(len(raw)-pos) {
			return DeepLinkConfig{}, fmt.Errorf("trusttunnel: truncated value for tag 0x%x", tag)
		}
		val := raw[pos : pos+int(length)]
		pos += int(length)

		if err := applyDeepLinkTag(&cfg, tag, val); err != nil {
			return DeepLinkConfig{}, err
		}
	}

	if cfg.Version > DeepLinkMaxVersion {
		return DeepLinkConfig{}, fmt.Errorf("trusttunnel: unsupported deep link version %d", cfg.Version)
	}
	if cfg.SubscriptionURL != "" {
		if !strings.HasPrefix(cfg.SubscriptionURL, "https://") {
			return DeepLinkConfig{}, fmt.Errorf("trusttunnel: subscription_url must start with https://")
		}
	} else {
		if cfg.Hostname == "" || len(cfg.Addresses) == 0 || cfg.Username == "" || cfg.Password == "" {
			return DeepLinkConfig{}, fmt.Errorf("trusttunnel: missing required deep link fields")
		}
	}
	return cfg, nil
}

func applyDeepLinkTag(cfg *DeepLinkConfig, tag uint64, val []byte) error {
	switch tag {
	case TagVersion:
		v, n, err := ReadVarInt(val)
		if err != nil || n != len(val) {
			return fmt.Errorf("trusttunnel: invalid version tag")
		}
		cfg.Version = v
	case TagHostname:
		cfg.Hostname = string(val)
	case TagAddresses:
		cfg.Addresses = append(cfg.Addresses, string(val))
	case TagCustomSNI:
		cfg.CustomSNI = string(val)
	case TagHasIPv6:
		b, err := decodeBoolByte(val, "has_ipv6")
		if err != nil {
			return err
		}
		cfg.HasIPv6 = b
	case TagUsername:
		cfg.Username = string(val)
	case TagPassword:
		cfg.Password = string(val)
	case TagSkipVerification:
		b, err := decodeBoolByte(val, "skip_verification")
		if err != nil {
			return err
		}
		cfg.SkipVerification = b
	case TagCertificate:
		cfg.CertificateDER = append([]byte(nil), val...)
	case TagUpstreamProtocol:
		if len(val) != 1 {
			return fmt.Errorf("trusttunnel: invalid upstream_protocol length %d", len(val))
		}
		switch val[0] {
		case UpstreamProtoByteHTTP2:
			cfg.UpstreamProtocol = UpstreamHTTP2
		case UpstreamProtoByteHTTP3:
			cfg.UpstreamProtocol = UpstreamHTTP3
		default:
			return fmt.Errorf("trusttunnel: unknown upstream_protocol 0x%02x", val[0])
		}
	case TagAntiDPI:
		b, err := decodeBoolByte(val, "anti_dpi")
		if err != nil {
			return err
		}
		cfg.AntiDPI = b
	case TagClientRandomPrefix:
		cfg.ClientRandomPrefix = string(val)
	case TagName:
		cfg.Name = string(val)
	case TagDNSUpstreams:
		list, err := decodeStringArray(val)
		if err != nil {
			return err
		}
		cfg.DNSUpstreams = list
	case TagSubscriptionURL:
		cfg.SubscriptionURL = string(val)
	case TagClientRandomAuthKey:
		cfg.ClientRandomAuthKey = string(val)
	case TagTLSProfile:
		if len(val) != 1 {
			return fmt.Errorf("trusttunnel: invalid tls_profile length %d (string form is rejected)", len(val))
		}
		tp, err := byteToTLSProfile(val[0])
		if err != nil {
			return err
		}
		cfg.TLSProfile = tp
	default:
		// Unknown tags MUST be ignored for forward compatibility (DEEP_LINK.md).
	}
	return nil
}

func decodeBoolByte(val []byte, name string) (bool, error) {
	if len(val) != 1 || (val[0] != 0x00 && val[0] != 0x01) {
		return false, fmt.Errorf("trusttunnel: invalid bool tag %s", name)
	}
	return val[0] == 0x01, nil
}

func decodeStringArray(val []byte) ([]string, error) {
	var out []string
	pos := 0
	for pos < len(val) {
		l, n, err := ReadVarInt(val[pos:])
		if err != nil {
			return nil, fmt.Errorf("trusttunnel: invalid string[] length: %w", err)
		}
		pos += n
		if l > uint64(len(val)-pos) {
			return nil, fmt.Errorf("trusttunnel: truncated string[] element")
		}
		out = append(out, string(val[pos:pos+int(l)]))
		pos += int(l)
	}
	return out, nil
}
