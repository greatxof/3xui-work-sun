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
	UnitTemplate     = "x-ui-trusttunnel@"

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
)

var (
	DefaultDNS = []string{
		net.IPv4(1, 1, 1, 1).String(),
		net.IPv4(8, 8, 8, 8).String(),
	}
	ValidTLSProfiles = []string{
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
	ID                 string `json:"id,omitempty"`
	Email              string `json:"email"`
	Username           string `json:"username,omitempty"`
	Password           string `json:"password,omitempty"`
	Enable             bool   `json:"enable"`
	SubID              string `json:"subId"`
	TotalGB            int64  `json:"totalGB"`
	ExpiryTime         int64  `json:"expiryTime"`
	LimitIP            int    `json:"limitIp,omitempty"`
	TLSProfile         string `json:"tlsProfile,omitempty"`
	UpstreamProtocol   string `json:"upstreamProtocol,omitempty"`
	AntiDPI            *bool  `json:"antiDpi,omitempty"`
	ClientRandomPrefix string `json:"clientRandomPrefix,omitempty"`
	Comment            string `json:"comment,omitempty"`
	CreatedAt          int64  `json:"created_at,omitempty"`
	UpdatedAt          int64  `json:"updated_at,omitempty"`
}

func (c ClientSettings) EffectiveUsername() string {
	if u := strings.TrimSpace(c.Username); u != "" {
		return u
	}
	return strings.TrimSpace(c.Email)
}

type InboundSettings struct {
	Hostname           string           `json:"hostname,omitempty"`
	CustomSNI          string           `json:"customSni,omitempty"`
	UpstreamProtocol   string           `json:"upstreamProtocol,omitempty"`
	TLSProfile         string           `json:"tlsProfile,omitempty"`
	AntiDPI            bool             `json:"antiDpi,omitempty"`
	ClientRandomPrefix string           `json:"clientRandomPrefix,omitempty"`
	DNS                []string         `json:"dns,omitempty"`
	HasIPv6            *bool            `json:"hasIpv6,omitempty"`
	TLSMode            string           `json:"tlsMode,omitempty"`
	CertPath           string           `json:"certPath,omitempty"`
	KeyPath            string           `json:"keyPath,omitempty"`
	ServerCert         string           `json:"serverCert,omitempty"`
	ServerKey          string           `json:"serverKey,omitempty"`
	Clients            []ClientSettings `json:"clients"`
}

func (s InboundSettings) IPv6Enabled() bool {
	if s.HasIPv6 == nil {
		return true
	}
	return *s.HasIPv6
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
	default:
		return TLSModeAuto
	}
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
	s.TLSProfile = NormalizeTLSProfile(s.TLSProfile)
	s.ClientRandomPrefix = strings.TrimSpace(s.ClientRandomPrefix)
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
		s.Clients[i].ClientRandomPrefix = strings.TrimSpace(s.Clients[i].ClientRandomPrefix)
	}
}

func cleanStringList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, entry := range items {
		for part := range strings.SplitSeq(entry, ",") {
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

func FormatHostPort(host string, port int) string {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if clean == "" {
		clean = WildcardIPv4()
	}
	return net.JoinHostPort(clean, fmt.Sprintf("%d", port))
}
