package trusttunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

const (
	DefaultPort      = 28443
	DefaultIPv6Port  = 28444
	DefaultConfigDir = "/etc/x-ui/trusttunnel"
	DefaultACMEDir   = "/var/lib/3xui-preview-acme"
	BaseMetricsPort  = 19870
	BaseSocks5Port   = 62900
	UnitTemplate     = "x-ui-trusttunnel@"

	ForwardModeDirect = "direct"
	ForwardModeSocks5 = "socks5"

	UpstreamHTTP2 = "http2"
	UpstreamHTTP3 = "http3"

	TLSProfileChrome       = "chrome"
	TLSProfileChromeCanary = "chrome_canary"
	TLSProfileSafari       = "safari"
	TLSProfileFirefox      = "firefox"
	TLSProfileOkHTTP       = "okhttp"
	TLSProfileOpenSSL      = "openssl"
	TLSProfileBoringSSL    = "boringssl"

	TLSModeAuto       = "auto"
	TLSModeACME       = "acme"
	TLSModeSelfSigned = "self-signed"
	TLSModeCustom     = "custom"
	TLSModeCustomPEM  = "custom-pem"

	TLSAuthNone                = "none"
	TLSAuthClientRandom        = "client_random"
	TLSAuthClientRandomAuthKey = "client_random_auth_key"

	ListenProtocolsBoth      = "both"
	ListenProtocolsHTTP2Only = "http2_only"
	ListenProtocolsQUICOnly  = "quic_only"

	DefaultQUICUDPPayloadSize = 1350
	MinQUICUDPPayloadSize     = 1200
	MaxQUICUDPPayloadSize     = 1452
)

var (
	DefaultDNS = []string{
		net.IPv4(1, 1, 1, 1).String(),
		net.IPv4(8, 8, 8, 8).String(),
	}
	AdGuardNonFilteringDNS = net.IPv4(46, 243, 231, 30).String()
	ValidTLSProfiles       = []string{
		TLSProfileChrome,
		TLSProfileChromeCanary,
		TLSProfileSafari,
		TLSProfileFirefox,
		TLSProfileOkHTTP,
		TLSProfileOpenSSL,
		TLSProfileBoringSSL,
	}
)

func LoopbackIP() string {
	return net.IPv4(127, 0, 0, 1).String()
}

func WildcardIPv4() string {
	return net.IPv4zero.String()
}

type ClientSettings struct {
	ID                  string `json:"id,omitempty"`
	Email               string `json:"email"`
	Username            string `json:"username,omitempty"`
	Password            string `json:"password,omitempty"`
	Enable              bool   `json:"enable"`
	SubID               string `json:"subId"`
	TotalGB             int64  `json:"totalGB"`
	ExpiryTime          int64  `json:"expiryTime"`
	LimitIP             int    `json:"limitIp,omitempty"`
	TLSProfile          string `json:"tlsProfile,omitempty"`
	UpstreamProtocol    string `json:"upstreamProtocol,omitempty"`
	CustomSNI           string `json:"customSni,omitempty"`
	AntiDPI             *bool  `json:"antiDpi,omitempty"`
	TLSAuthType         string `json:"tlsAuthType,omitempty"`
	ClientRandomPrefix  string `json:"clientRandomPrefix,omitempty"`
	ClientRandomAuthKey string `json:"clientRandomAuthKey,omitempty"`
	Comment             string `json:"comment,omitempty"`
	CreatedAt           int64  `json:"created_at,omitempty"`
	UpdatedAt           int64  `json:"updated_at,omitempty"`
}

func (c ClientSettings) EffectiveUsername() string {
	if u := strings.TrimSpace(c.Username); u != "" {
		return u
	}
	return strings.TrimSpace(c.Email)
}

type InboundSettings struct {
	Hostname                 string           `json:"hostname,omitempty"`
	CustomSNI                string           `json:"customSni,omitempty"`
	UpstreamProtocol         string           `json:"upstreamProtocol,omitempty"`
	ListenProtocolsMode      string           `json:"listenProtocolsMode,omitempty"`
	ForwardMode              string           `json:"forwardMode,omitempty"`
	TLSProfile               string           `json:"tlsProfile,omitempty"`
	AntiDPI                  bool             `json:"antiDpi,omitempty"`
	TLSAuthType              string           `json:"tlsAuthType,omitempty"`
	ClientRandomPrefix       string           `json:"clientRandomPrefix,omitempty"`
	ClientRandomAuthKey      string           `json:"clientRandomAuthKey,omitempty"`
	QUICUDPPayloadSize       int              `json:"quicUdpPayloadSize,omitempty"`
	QUICEnableEarlyData      *bool            `json:"quicEnableEarlyData,omitempty"`
	QUICAllowActiveMigration *bool            `json:"quicAllowActiveMigration,omitempty"`
	ExternalPort             int              `json:"externalPort,omitempty"`
	DNS                      []string         `json:"dns,omitempty"`
	HasIPv6                  *bool            `json:"hasIpv6,omitempty"`
	TLSMode                  string           `json:"tlsMode,omitempty"`
	CertPath                 string           `json:"certPath,omitempty"`
	KeyPath                  string           `json:"keyPath,omitempty"`
	ServerCert               string           `json:"serverCert,omitempty"`
	ServerKey                string           `json:"serverKey,omitempty"`
	Clients                  []ClientSettings `json:"clients"`
}

func (s InboundSettings) IPv6Enabled() bool {
	if s.HasIPv6 == nil {
		return true
	}
	return *s.HasIPv6
}

func (s InboundSettings) EffectiveTLSAuthType() string {
	return ResolveTLSAuthType(s.TLSAuthType, s.ClientRandomPrefix, s.ClientRandomAuthKey)
}

func (s InboundSettings) EffectiveListenProtocolsMode() string {
	return NormalizeListenProtocolsMode(s.ListenProtocolsMode)
}

func (s InboundSettings) EffectiveForwardMode() string {
	return NormalizeForwardMode(s.ForwardMode)
}

func (s InboundSettings) EffectiveQUICUDPPayloadSize() int {
	if s.QUICUDPPayloadSize >= MinQUICUDPPayloadSize && s.QUICUDPPayloadSize <= MaxQUICUDPPayloadSize {
		return s.QUICUDPPayloadSize
	}
	return DefaultQUICUDPPayloadSize
}

func (s InboundSettings) EffectiveQUICEnableEarlyData() bool {
	if s.QUICEnableEarlyData == nil {
		return true
	}
	return *s.QUICEnableEarlyData
}

func (s InboundSettings) EffectiveQUICAllowActiveMigration() bool {
	if s.QUICAllowActiveMigration == nil {
		return false
	}
	return *s.QUICAllowActiveMigration
}

type Instance struct {
	Id            int
	Tag           string
	Remark        string
	Listen        string
	Port          int
	Enable        bool
	ShareAddr     string
	Settings      InboundSettings
	ActiveClients []ClientSettings
}

type ClientTrafficDelta struct {
	Email     string
	InboundID int
	Up        int64
	Down      int64
}

type InboundTrafficDelta struct {
	InboundID int
	Tag       string
	Up        int64
	Down      int64
}

func MetricsPort(inboundID int) int {
	return BaseMetricsPort + inboundID
}

func Socks5Port(inboundID int) int {
	return BaseSocks5Port + inboundID
}

func Socks5Address(inboundID int) string {
	return FormatHostPort(LoopbackIP(), Socks5Port(inboundID))
}

func UnitName(inboundID int) string {
	return fmt.Sprintf("%s%d.service", UnitTemplate, inboundID)
}

func InstanceDir(configDir string, inboundID int) string {
	base := strings.TrimSpace(configDir)
	if base == "" {
		base = DefaultConfigDir
	}
	return filepath.Join(base, fmt.Sprintf("instance-%d", inboundID))
}

func NormalizeUpstreamProtocol(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case UpstreamHTTP3, "quic", "h3":
		return UpstreamHTTP3
	default:
		return UpstreamHTTP2
	}
}

func NormalizeTLSProfile(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case TLSProfileChromeCanary:
		return TLSProfileChromeCanary
	case TLSProfileSafari:
		return TLSProfileSafari
	case TLSProfileFirefox:
		return TLSProfileFirefox
	case TLSProfileOkHTTP:
		return TLSProfileOkHTTP
	case TLSProfileOpenSSL:
		return TLSProfileOpenSSL
	case TLSProfileBoringSSL:
		return TLSProfileBoringSSL
	default:
		return TLSProfileChrome
	}
}

func IsValidTLSProfile(raw string) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	for _, p := range ValidTLSProfiles {
		if v == p {
			return true
		}
	}
	return false
}

func NormalizeTLSMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case TLSModeACME:
		return TLSModeACME
	case TLSModeSelfSigned, "selfsigned":
		return TLSModeSelfSigned
	case TLSModeCustom:
		return TLSModeCustom
	case TLSModeCustomPEM, "custom_pem", "pem":
		return TLSModeCustomPEM
	default:
		return TLSModeAuto
	}
}

func NormalizeTLSAuthType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case TLSAuthClientRandom:
		return TLSAuthClientRandom
	case TLSAuthClientRandomAuthKey:
		return TLSAuthClientRandomAuthKey
	case TLSAuthNone:
		return TLSAuthNone
	default:
		return ""
	}
}

func ResolveTLSAuthType(rawType, prefix, authKey string) string {
	if norm := NormalizeTLSAuthType(rawType); norm != "" {
		return norm
	}
	if strings.TrimSpace(authKey) != "" {
		return TLSAuthClientRandomAuthKey
	}
	if strings.TrimSpace(prefix) != "" {
		return TLSAuthClientRandom
	}
	return TLSAuthNone
}

func NormalizeListenProtocolsMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ListenProtocolsHTTP2Only, "http2", "tcp", "tcp_only":
		return ListenProtocolsHTTP2Only
	case ListenProtocolsQUICOnly, "quic", "http3", "udp", "udp_only":
		return ListenProtocolsQUICOnly
	default:
		return ListenProtocolsBoth
	}
}

func NormalizeForwardMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ForwardModeSocks5:
		return ForwardModeSocks5
	default:
		return ForwardModeDirect
	}
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return len(s) > 0
}

// ValidateClientRandomSequences validates comma-separated hex prefix or prefix/mask entries.
// Each hex part must have an even number of hex chars (2..64 = 1..32 bytes).
// When /mask is present, mask length must match prefix length.
func ValidateClientRandomSequences(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		entry := strings.TrimSpace(p)
		if entry == "" {
			continue
		}
		segments := strings.Split(entry, "/")
		if len(segments) > 2 {
			return nil, fmt.Errorf("trusttunnel: invalid client_random_prefix %q: too many '/' separators", entry)
		}
		prefix := strings.TrimSpace(segments[0])
		if len(prefix) == 0 || len(prefix) > 64 || len(prefix)%2 != 0 || !isHexString(prefix) {
			return nil, fmt.Errorf("trusttunnel: invalid client_random_prefix %q: prefix must be 2..64 even hex chars", entry)
		}
		if len(segments) == 2 {
			mask := strings.TrimSpace(segments[1])
			if len(mask) != len(prefix) || !isHexString(mask) {
				return nil, fmt.Errorf("trusttunnel: invalid client_random_prefix %q: mask must be hex with same length as prefix", entry)
			}
			out = append(out, strings.ToLower(prefix)+"/"+strings.ToLower(mask))
		} else {
			out = append(out, strings.ToLower(prefix))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("trusttunnel: client_random_prefix contains no valid hex sequences")
	}
	return out, nil
}

// ValidateClientRandomAuthKey validates an even-length hex key (2..64 hex chars, typically 32 hex = 16 bytes).
func ValidateClientRandomAuthKey(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > 64 || len(trimmed)%2 != 0 || !isHexString(trimmed) {
		return "", fmt.Errorf("trusttunnel: client_random_auth_key must be 2..64 even hex chars")
	}
	return strings.ToLower(trimmed), nil
}

func ValidateInboundSettings(s InboundSettings) error {
	if s.QUICUDPPayloadSize != 0 && (s.QUICUDPPayloadSize < MinQUICUDPPayloadSize || s.QUICUDPPayloadSize > MaxQUICUDPPayloadSize) {
		return fmt.Errorf("trusttunnel: quicUdpPayloadSize must be between %d and %d", MinQUICUDPPayloadSize, MaxQUICUDPPayloadSize)
	}
	if s.ExternalPort < 0 || s.ExternalPort > 65535 {
		return fmt.Errorf("trusttunnel: externalPort must be between 0 and 65535")
	}
	if _, err := ValidateClientRandomSequences(s.ClientRandomPrefix); err != nil {
		return err
	}
	if _, err := ValidateClientRandomAuthKey(s.ClientRandomAuthKey); err != nil {
		return err
	}
	for _, c := range s.Clients {
		if _, err := ValidateClientRandomSequences(c.ClientRandomPrefix); err != nil {
			return fmt.Errorf("client %q: %w", c.Email, err)
		}
		if _, err := ValidateClientRandomAuthKey(c.ClientRandomAuthKey); err != nil {
			return fmt.Errorf("client %q: %w", c.Email, err)
		}
	}
	return nil
}

// EffectiveClientTLSAuth resolves the mutually exclusive TLS auth mode and value for a client,
// inheriting inbound defaults when the client does not specify a personal override.
func EffectiveClientTLSAuth(inbound InboundSettings, client ClientSettings) (authType, prefix, authKey string) {
	cType := NormalizeTLSAuthType(client.TLSAuthType)
	cPrefix := strings.TrimSpace(client.ClientRandomPrefix)
	cKey := strings.TrimSpace(client.ClientRandomAuthKey)

	if cType == TLSAuthNone {
		return TLSAuthNone, "", ""
	}
	if cType == TLSAuthClientRandomAuthKey {
		if cKey != "" {
			return TLSAuthClientRandomAuthKey, "", strings.ToLower(cKey)
		}
		if strings.TrimSpace(inbound.ClientRandomAuthKey) != "" {
			return TLSAuthClientRandomAuthKey, "", strings.ToLower(strings.TrimSpace(inbound.ClientRandomAuthKey))
		}
		return TLSAuthNone, "", ""
	}
	if cType == TLSAuthClientRandom {
		if cPrefix != "" {
			return TLSAuthClientRandom, cPrefix, ""
		}
		if strings.TrimSpace(inbound.ClientRandomPrefix) != "" {
			return TLSAuthClientRandom, strings.TrimSpace(inbound.ClientRandomPrefix), ""
		}
		return TLSAuthNone, "", ""
	}
	// No explicit client tlsAuthType: check client-level value overrides first.
	if cKey != "" {
		return TLSAuthClientRandomAuthKey, "", strings.ToLower(cKey)
	}
	if cPrefix != "" {
		return TLSAuthClientRandom, cPrefix, ""
	}
	// Inherit from inbound.
	inType := inbound.EffectiveTLSAuthType()
	switch inType {
	case TLSAuthClientRandomAuthKey:
		if k := strings.TrimSpace(inbound.ClientRandomAuthKey); k != "" {
			return TLSAuthClientRandomAuthKey, "", strings.ToLower(k)
		}
	case TLSAuthClientRandom:
		if p := strings.TrimSpace(inbound.ClientRandomPrefix); p != "" {
			return TLSAuthClientRandom, p, ""
		}
	}
	return TLSAuthNone, "", ""
}

func ParseSettings(raw string) (InboundSettings, error) {
	var s InboundSettings
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return s, err
		}
	}
	NormalizeSettings(&s)
	return s, nil
}

func NormalizeSettings(s *InboundSettings) {
	if s == nil {
		return
	}
	s.Hostname = strings.TrimSpace(s.Hostname)
	s.CustomSNI = strings.TrimSpace(s.CustomSNI)
	s.UpstreamProtocol = NormalizeUpstreamProtocol(s.UpstreamProtocol)
	s.ListenProtocolsMode = NormalizeListenProtocolsMode(s.ListenProtocolsMode)
	if strings.TrimSpace(s.ForwardMode) != "" {
		s.ForwardMode = NormalizeForwardMode(s.ForwardMode)
	}
	s.TLSProfile = NormalizeTLSProfile(s.TLSProfile)
	s.ClientRandomPrefix = strings.TrimSpace(s.ClientRandomPrefix)
	s.ClientRandomAuthKey = strings.ToLower(strings.TrimSpace(s.ClientRandomAuthKey))
	s.TLSAuthType = ResolveTLSAuthType(s.TLSAuthType, s.ClientRandomPrefix, s.ClientRandomAuthKey)
	s.TLSMode = NormalizeTLSMode(s.TLSMode)
	s.CertPath = strings.TrimSpace(s.CertPath)
	s.KeyPath = strings.TrimSpace(s.KeyPath)

	cleanedDNS := cleanStringList(s.DNS)
	if len(cleanedDNS) == 0 {
		cleanedDNS = append(cleanedDNS, DefaultDNS...)
	}
	s.DNS = cleanedDNS

	if s.Clients == nil {
		s.Clients = []ClientSettings{}
	}
	for i := range s.Clients {
		s.Clients[i].Email = strings.TrimSpace(s.Clients[i].Email)
		s.Clients[i].Username = strings.TrimSpace(s.Clients[i].Username)
		if s.Clients[i].Username == "" {
			s.Clients[i].Username = s.Clients[i].Email
		}
		if s.Clients[i].ID == "" {
			s.Clients[i].ID = s.Clients[i].Email
		}
		if strings.TrimSpace(s.Clients[i].TLSProfile) != "" {
			s.Clients[i].TLSProfile = NormalizeTLSProfile(s.Clients[i].TLSProfile)
		}
		if strings.TrimSpace(s.Clients[i].UpstreamProtocol) != "" {
			s.Clients[i].UpstreamProtocol = NormalizeUpstreamProtocol(s.Clients[i].UpstreamProtocol)
		}
		s.Clients[i].CustomSNI = strings.TrimSpace(s.Clients[i].CustomSNI)
		s.Clients[i].TLSAuthType = NormalizeTLSAuthType(s.Clients[i].TLSAuthType)
		s.Clients[i].ClientRandomPrefix = strings.TrimSpace(s.Clients[i].ClientRandomPrefix)
		s.Clients[i].ClientRandomAuthKey = strings.ToLower(strings.TrimSpace(s.Clients[i].ClientRandomAuthKey))
	}
}

func cleanStringList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, entry := range items {
		replaced := strings.NewReplacer("\r\n", ",", "\n", ",", "\r", ",").Replace(entry)
		for part := range strings.SplitSeq(replaced, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func InstanceFromInbound(ib *model.Inbound) (Instance, bool) {
	if ib == nil || ib.Protocol != model.TrustTunnel {
		return Instance{}, false
	}
	settings, err := ParseSettings(ib.Settings)
	if err != nil {
		return Instance{}, false
	}
	active := make([]ClientSettings, 0, len(settings.Clients))
	for _, c := range settings.Clients {
		if c.Enable && c.EffectiveUsername() != "" && c.Password != "" {
			active = append(active, c)
		}
	}
	return Instance{
		Id:            ib.Id,
		Tag:           ib.Tag,
		Remark:        ib.Remark,
		Listen:        ib.Listen,
		Port:          ib.Port,
		Enable:        ib.Enable,
		ShareAddr:     ib.ShareAddr,
		Settings:      settings,
		ActiveClients: active,
	}, true
}

func IsIPv6Listen(listen string) bool {
	trimmed := strings.Trim(strings.TrimSpace(listen), "[]")
	if trimmed == "" {
		return false
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.To4() == nil
}

func IsLoopbackListen(listen string) bool {
	trimmed := strings.Trim(strings.TrimSpace(listen), "[]")
	if trimmed == "" {
		return false
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func FormatHostPort(host string, port int) string {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if clean == "" {
		clean = WildcardIPv4()
	}
	return net.JoinHostPort(clean, fmt.Sprintf("%d", port))
}
