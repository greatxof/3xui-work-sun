package openvpn

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

const (
	DefaultTLSMode     = "tls-crypt"
	TLSModeAuth        = "tls-auth"
	DefaultDataCiphers = "AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305"
	DefaultConfigDir   = "/etc/x-ui/openvpn"
	DefaultStatusDir   = "/run/openvpn"
	BaseManagementPort = 7500
	InterfacePrefix    = "tun-ovpn-"
	UnitTemplate       = "x-ui-openvpn@"
)

var (
	DefaultSubnet = net.IPv4(10, 8, 0, 0).String() + "/24"
	DefaultDNS    = []string{net.IPv4(1, 1, 1, 1).String(), net.IPv4(8, 8, 8, 8).String()}
)

type ClientSettings struct {
	ID         string `json:"id,omitempty"`
	Email      string `json:"email"`
	Enable     bool   `json:"enable"`
	SubID      string `json:"subId"`
	TotalGB    int64  `json:"totalGB"`
	ExpiryTime int64  `json:"expiryTime"`
	Serial     string `json:"serial,omitempty"`
	Cert       string `json:"cert,omitempty"`
	Key        string `json:"key,omitempty"`
	LimitIP    int    `json:"limitIp,omitempty"`
	Comment    string `json:"comment,omitempty"`
	CreatedAt  int64  `json:"created_at,omitempty"`
	UpdatedAt  int64  `json:"updated_at,omitempty"`
}

type InboundSettings struct {
	Subnet         string           `json:"subnet"`
	DNS            []string         `json:"dns"`
	TLSMode        string           `json:"tlsMode"`
	DataCiphers    string           `json:"dataCiphers"`
	CACert         string           `json:"caCert,omitempty"`
	CAKey          string           `json:"caKey,omitempty"`
	ServerCert     string           `json:"serverCert,omitempty"`
	ServerKey      string           `json:"serverKey,omitempty"`
	TLSKey         string           `json:"tlsKey,omitempty"`
	CRLPem         string           `json:"crlPem,omitempty"`
	RevokedSerials []string         `json:"revokedSerials,omitempty"`
	Clients        []ClientSettings `json:"clients"`
}

type Instance struct {
	Id             int
	Tag            string
	Remark         string
	Listen         string
	Port           int
	Enable         bool
	Settings       InboundSettings
	ActiveClients  []ClientSettings
	RevokedSerials []string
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

func ManagementPort(inboundID int) int {
	return BaseManagementPort + inboundID
}

func InterfaceName(inboundID int) string {
	return fmt.Sprintf("%s%d", InterfacePrefix, inboundID)
}

func UnitName(inboundID int) string {
	return fmt.Sprintf("%s%d.service", UnitTemplate, inboundID)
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
	s.Subnet = strings.TrimSpace(s.Subnet)
	if s.Subnet == "" {
		s.Subnet = DefaultSubnet
	}
	s.TLSMode = strings.TrimSpace(strings.ToLower(s.TLSMode))
	if s.TLSMode != TLSModeAuth {
		s.TLSMode = DefaultTLSMode
	}
	s.DataCiphers = strings.TrimSpace(s.DataCiphers)
	if s.DataCiphers == "" {
		s.DataCiphers = DefaultDataCiphers
	}
	cleanedDNS := make([]string, 0, len(s.DNS))
	for _, entry := range s.DNS {
		for part := range strings.SplitSeq(entry, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				cleanedDNS = append(cleanedDNS, trimmed)
			}
		}
	}
	if len(cleanedDNS) == 0 {
		cleanedDNS = append(cleanedDNS, DefaultDNS...)
	}
	s.DNS = cleanedDNS
	if s.Clients == nil {
		s.Clients = []ClientSettings{}
	}
}

func ValidateSubnetCIDR(subnet string) (net.IP, net.IPMask, error) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(subnet))
	if err != nil {
		return nil, nil, fmt.Errorf("openvpn: invalid subnet %q: %w", subnet, err)
	}
	ip4 := ip.To4()
	if ip4 == nil || ipNet == nil || len(ipNet.Mask) != net.IPv4len {
		return nil, nil, fmt.Errorf("openvpn: subnet %q must be an IPv4 CIDR", subnet)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 16 || ones > 30 {
		return nil, nil, fmt.Errorf("openvpn: subnet %q prefix length must be between /16 and /30", subnet)
	}
	return ipNet.IP.To4(), ipNet.Mask, nil
}

func InstanceFromInbound(ib *model.Inbound) (Instance, bool) {
	if ib == nil || ib.Protocol != model.OpenVPN {
		return Instance{}, false
	}
	settings, err := ParseSettings(ib.Settings)
	if err != nil {
		return Instance{}, false
	}
	active := make([]ClientSettings, 0, len(settings.Clients))
	revoked := append([]string(nil), settings.RevokedSerials...)
	for _, c := range settings.Clients {
		if c.Enable {
			active = append(active, c)
		} else if strings.TrimSpace(c.Serial) != "" {
			revoked = append(revoked, strings.TrimSpace(c.Serial))
		}
	}
	return Instance{
		Id:             ib.Id,
		Tag:            ib.Tag,
		Remark:         ib.Remark,
		Listen:         ib.Listen,
		Port:           ib.Port,
		Enable:         ib.Enable,
		Settings:       settings,
		ActiveClients:  active,
		RevokedSerials: DedupeSerials(revoked),
	}, true
}

func DedupeSerials(serials []string) []string {
	seen := make(map[string]struct{}, len(serials))
	out := make([]string, 0, len(serials))
	for _, s := range serials {
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}
