package openvpn

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

const (
	ProtoUDP           = "udp"
	ProtoTCPServer     = "tcp-server"
	ProtoUDP6          = "udp6"
	ProtoTCP6Server    = "tcp6-server"
	ClientProtoUDP     = "udp"
	ClientProtoTCP     = "tcp-client"
	ClientProtoUDP6    = "udp6"
	ClientProtoTCP6    = "tcp6-client"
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
	DefaultDNS6   = []string{
		net.IP{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}.String(),
		net.IP{0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88}.String(),
	}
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
	Proto          string           `json:"proto,omitempty"`
	Subnet         string           `json:"subnet"`
	SubnetIPv6     string           `json:"subnetIpv6,omitempty"`
	DNS            []string         `json:"dns"`
	DNS6           []string         `json:"dns6,omitempty"`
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

func NormalizeProto(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ProtoUDP6:
		return ProtoUDP6
	case ProtoTCP6Server, "tcp6":
		return ProtoTCP6Server
	case ProtoTCPServer, "tcp", "tcp4", "tcp4-server":
		return ProtoTCPServer
	default:
		return ProtoUDP
	}
}

func ClientProto(serverProto string) string {
	switch NormalizeProto(serverProto) {
	case ProtoUDP6:
		return ClientProtoUDP6
	case ProtoTCP6Server:
		return ClientProtoTCP6
	case ProtoTCPServer:
		return ClientProtoTCP
	default:
		return ClientProtoUDP
	}
}

func IsTCPProto(proto string) bool {
	p := NormalizeProto(proto)
	return p == ProtoTCPServer || p == ProtoTCP6Server
}

func IsIPv6Proto(proto string) bool {
	p := NormalizeProto(proto)
	return p == ProtoUDP6 || p == ProtoTCP6Server
}

func TransportProtocol(proto string) string {
	if IsTCPProto(proto) {
		return "tcp"
	}
	return "udp"
}

func DefaultIPv6Subnet(inboundID int) string {
	id := inboundID
	if id <= 0 || id > 0xffff {
		id = 1
	}
	return fmt.Sprintf("fd00:10:8:%x::/64", id)
}

func (s InboundSettings) HasIPv6() bool {
	return IsIPv6Proto(s.Proto) || strings.TrimSpace(s.SubnetIPv6) != ""
}

func (s InboundSettings) EffectiveSubnetIPv6(inboundID int) string {
	if trimmed := strings.TrimSpace(s.SubnetIPv6); trimmed != "" {
		return trimmed
	}
	if IsIPv6Proto(s.Proto) {
		return DefaultIPv6Subnet(inboundID)
	}
	return ""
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
	s.Proto = NormalizeProto(s.Proto)
	s.Subnet = strings.TrimSpace(s.Subnet)
	if s.Subnet == "" {
		s.Subnet = DefaultSubnet
	}
	s.SubnetIPv6 = strings.TrimSpace(s.SubnetIPv6)
	s.TLSMode = strings.TrimSpace(strings.ToLower(s.TLSMode))
	if s.TLSMode != TLSModeAuth {
		s.TLSMode = DefaultTLSMode
	}
	s.DataCiphers = strings.TrimSpace(s.DataCiphers)
	if s.DataCiphers == "" {
		s.DataCiphers = DefaultDataCiphers
	}
	cleanedDNS := cleanStringList(s.DNS)
	if len(cleanedDNS) == 0 {
		cleanedDNS = append(cleanedDNS, DefaultDNS...)
	}
	s.DNS = cleanedDNS

	cleanedDNS6 := cleanStringList(s.DNS6)
	if len(cleanedDNS6) == 0 && s.HasIPv6() {
		cleanedDNS6 = append(cleanedDNS6, DefaultDNS6...)
	}
	s.DNS6 = cleanedDNS6

	if s.Clients == nil {
		s.Clients = []ClientSettings{}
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

func ValidateSubnetIPv6CIDR(subnet string) (string, error) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(subnet))
	if err != nil {
		return "", fmt.Errorf("openvpn: invalid IPv6 subnet %q: %w", subnet, err)
	}
	if ip == nil || ip.To4() != nil || ip.To16() == nil || ipNet == nil {
		return "", fmt.Errorf("openvpn: subnet %q must be an IPv6 CIDR", subnet)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 128 || ones < 48 || ones > 112 {
		return "", fmt.Errorf("openvpn: IPv6 subnet %q prefix length must be between /48 and /112", subnet)
	}
	return ipNet.String(), nil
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
