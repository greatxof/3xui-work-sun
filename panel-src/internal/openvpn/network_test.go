package openvpn

import (
	"errors"
	"strings"
	"testing"
)

type recordedCmd struct {
	name string
	args []string
}

func (c recordedCmd) String() string {
	return c.name + " " + strings.Join(c.args, " ")
}

func hasRecordedCmd(cmds []recordedCmd, substr string) bool {
	for _, c := range cmds {
		if strings.Contains(c.String(), substr) {
			return true
		}
	}
	return false
}

func TestSetupAndCleanupNftablesIPv6UDPAndTCP(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cfg       NetworkConfig
		wantInput string
		wantNat6  string
		wantUfw   string
	}{
		{
			name: "udp6",
			cfg: NetworkConfig{
				InboundID:  11,
				Port:       21194,
				Proto:      ProtoUDP6,
				Subnet:     "10.8.11.0/24",
				SubnetIPv6: "fd00:10:8:11::/64",
			},
			wantInput: `nft add rule inet xui_openvpn input meta nfproto ipv6 udp dport 21194 accept comment "ovpn-11"`,
			wantNat6:  `nft add rule ip6 xui_openvpn_nat postrouting ip6 saddr fd00:10:8:11::/64 oifname "ens3" masquerade comment "ovpn-11"`,
			wantUfw:   "ufw allow 21194/udp",
		},
		{
			name: "tcp6-server",
			cfg: NetworkConfig{
				InboundID:  12,
				Port:       21195,
				Proto:      ProtoTCP6Server,
				Subnet:     "10.8.12.0/24",
				SubnetIPv6: "fd00:10:8:12::/64",
			},
			wantInput: `nft add rule inet xui_openvpn input meta nfproto ipv6 tcp dport 21195 accept comment "ovpn-12"`,
			wantNat6:  `nft add rule ip6 xui_openvpn_nat postrouting ip6 saddr fd00:10:8:12::/64 oifname "ens3" masquerade comment "ovpn-12"`,
			wantUfw:   "ufw allow 21195/tcp",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cmds []recordedCmd
			var sysctls []string

			run := func(name string, args ...string) (string, error) {
				cmds = append(cmds, recordedCmd{name: name, args: append([]string(nil), args...)})
				if name == "ip" && len(args) >= 1 && args[0] == "-4" {
					return "default via 198.51.100.1 dev ens3\n", nil
				}
				if name == "ip" && len(args) >= 1 && args[0] == "-6" {
					return "default via 2001:db8::1 dev ens3\n", nil
				}
				if name == "ufw" && len(args) == 1 && args[0] == "status" {
					return "Status: active\n", nil
				}
				if name == "nft" && len(args) >= 2 && args[0] == "-a" && args[1] == "list" {
					comment := `comment "ovpn-` + strings.TrimPrefix(InterfaceName(tc.cfg.InboundID), InterfacePrefix) + `"`
					return "\taccept " + comment + " # handle 42\n", nil
				}
				return "", nil
			}
			lookPath := func(file string) (string, error) {
				if file == "nft" || file == "ufw" {
					return "/usr/sbin/" + file, nil
				}
				return "", errors.New("not found")
			}
			writeSysctl := func(path, value string) error {
				sysctls = append(sysctls, path+"="+strings.TrimSpace(value))
				return nil
			}

			if err := setupInboundNetworkWith(tc.cfg, run, lookPath, writeSysctl); err != nil {
				t.Fatalf("setupInboundNetworkWith failed: %v", err)
			}

			joinedSysctl := strings.Join(sysctls, ",")
			if !strings.Contains(joinedSysctl, "/proc/sys/net/ipv4/ip_forward=1") {
				t.Fatalf("expected IPv4 forwarding enabled, got %v", sysctls)
			}
			if !strings.Contains(joinedSysctl, "/proc/sys/net/ipv6/conf/all/forwarding=1") {
				t.Fatalf("expected IPv6 forwarding enabled, got %v", sysctls)
			}
			if !hasRecordedCmd(cmds, tc.wantInput) {
				t.Fatalf("missing nft input rule %q in %v", tc.wantInput, cmds)
			}
			if !hasRecordedCmd(cmds, tc.wantNat6) {
				t.Fatalf("missing nft nat66 rule %q in %v", tc.wantNat6, cmds)
			}
			wantFwd := `nft add rule inet xui_openvpn forward iifname "` + InterfaceName(tc.cfg.InboundID) + `" oifname "ens3" accept`
			if !hasRecordedCmd(cmds, wantFwd) {
				t.Fatalf("missing nft forward rule %q in %v", wantFwd, cmds)
			}
			if !hasRecordedCmd(cmds, tc.wantUfw) {
				t.Fatalf("missing ufw rule %q in %v", tc.wantUfw, cmds)
			}

			cmds = nil
			cleanupInboundNetworkWith(tc.cfg, run, lookPath)
			for _, del := range []string{
				"nft delete rule inet xui_openvpn input handle 42",
				"nft delete rule inet xui_openvpn forward handle 42",
				"nft delete rule ip xui_openvpn_nat postrouting handle 42",
				"nft delete rule ip6 xui_openvpn_nat postrouting handle 42",
			} {
				if !hasRecordedCmd(cmds, del) {
					t.Fatalf("cleanup missing %q in %v", del, cmds)
				}
			}
		})
	}
}

func TestSetupIPv4OnlyDoesNotTouchIPv6ForwardingOrNat66(t *testing.T) {
	var cmds []recordedCmd
	var sysctls []string

	run := func(name string, args ...string) (string, error) {
		cmds = append(cmds, recordedCmd{name: name, args: append([]string(nil), args...)})
		if name == "ip" {
			return "default via 198.51.100.1 dev eth0\n", nil
		}
		return "", nil
	}
	lookPath := func(file string) (string, error) {
		if file == "nft" {
			return "/usr/sbin/nft", nil
		}
		return "", errors.New("not found")
	}
	writeSysctl := func(path, value string) error {
		sysctls = append(sysctls, path+"="+strings.TrimSpace(value))
		return nil
	}

	cfg := NetworkConfig{
		InboundID: 8,
		Port:      41194,
		Proto:     ProtoUDP,
		Subnet:    "10.8.0.0/24",
	}
	if err := setupInboundNetworkWith(cfg, run, lookPath, writeSysctl); err != nil {
		t.Fatalf("setupInboundNetworkWith(ipv4) failed: %v", err)
	}
	if strings.Contains(strings.Join(sysctls, ","), "ipv6") {
		t.Fatalf("IPv4-only setup must not enable IPv6 forwarding: %v", sysctls)
	}
	if hasRecordedCmd(cmds, "ip6 saddr") {
		t.Fatalf("IPv4-only setup must not add ip6 masquerade rule: %v", cmds)
	}
	if !hasRecordedCmd(cmds, `nft add rule ip xui_openvpn_nat postrouting ip saddr 10.8.0.0/24 oifname "eth0" masquerade comment "ovpn-8"`) {
		t.Fatalf("IPv4-only setup missing IPv4 masquerade rule: %v", cmds)
	}
}

func TestSetupIP6TablesFallbackForIPv6TCP(t *testing.T) {
	var cmds []recordedCmd
	run := func(name string, args ...string) (string, error) {
		cmds = append(cmds, recordedCmd{name: name, args: append([]string(nil), args...)})
		if name == "ip" {
			return "default dev ens3\n", nil
		}
		if (name == "iptables" || name == "ip6tables") && len(args) > 0 && (args[0] == "-C" || (len(args) > 2 && args[2] == "-C")) {
			return "", errors.New("rule missing")
		}
		return "", nil
	}
	lookPath := func(file string) (string, error) {
		if file == "iptables" || file == "ip6tables" {
			return "/usr/sbin/" + file, nil
		}
		return "", errors.New("not found")
	}

	cfg := NetworkConfig{
		InboundID:  12,
		Port:       21195,
		Proto:      ProtoTCP6Server,
		Subnet:     "10.8.12.0/24",
		SubnetIPv6: "fd00:10:8:12::/64",
	}
	if err := setupInboundNetworkWith(cfg, run, lookPath, func(string, string) error { return nil }); err != nil {
		t.Fatalf("setupInboundNetworkWith(ip6tables) failed: %v", err)
	}
	for _, want := range []string{
		"ip6tables -A INPUT -p tcp --dport 21195 -j ACCEPT",
		"ip6tables -A FORWARD -i tun-ovpn-12 -o ens3 -j ACCEPT",
		"ip6tables -t nat -A POSTROUTING -s fd00:10:8:12::/64 -o ens3 -j MASQUERADE",
	} {
		if !hasRecordedCmd(cmds, want) {
			t.Fatalf("missing ip6tables fallback command %q in %v", want, cmds)
		}
	}
}
