package openvpn

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

const (
	nftTableName    = "xui_openvpn"
	nftNatTableName = "xui_openvpn_nat"
)

type cmdRunner func(name string, args ...string) (string, error)
type lookPathFn func(file string) (string, error)
type sysctlWriter func(path, value string) error

type NetworkConfig struct {
	InboundID  int
	Port       int
	Proto      string
	Subnet     string
	SubnetIPv6 string
}

func (c NetworkConfig) HasIPv6() bool {
	return IsIPv6Proto(c.Proto) || strings.TrimSpace(c.SubnetIPv6) != ""
}

func (c NetworkConfig) EffectiveSubnetIPv6() string {
	if trimmed := strings.TrimSpace(c.SubnetIPv6); trimmed != "" {
		return trimmed
	}
	if IsIPv6Proto(c.Proto) {
		return DefaultIPv6Subnet(c.InboundID)
	}
	return ""
}

func ensureSysctlValue(procPath, sysctlKey string, run cmdRunner, writeFn sysctlWriter) error {
	if writeFn != nil {
		if err := writeFn(procPath, "1\n"); err == nil {
			return nil
		}
	}
	if _, err := run("sysctl", "-w", sysctlKey+"=1"); err != nil {
		return fmt.Errorf("openvpn: enable %s: %w", sysctlKey, err)
	}
	return nil
}

func detectRouteEgress(args []string, fallback string, run cmdRunner) string {
	out, err := run("ip", args...)
	if err == nil {
		for line := range strings.SplitSeq(out, "\n") {
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "dev" && fields[i+1] != "" && fields[i+1] != "lo" {
					return fields[i+1]
				}
			}
		}
	}
	return fallback
}

func detectEgressInterface(run cmdRunner) string {
	return detectRouteEgress([]string{"-4", "route", "show", "default"}, "eth0", run)
}

func detectEgressInterfaceIPv6(run cmdRunner, fallback string) string {
	return detectRouteEgress([]string{"-6", "route", "show", "default"}, fallback, run)
}

func setupInboundNetworkWith(cfg NetworkConfig, run cmdRunner, lookPath lookPathFn, writeFn sysctlWriter) error {
	if err := ensureSysctlValue("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward", run, writeFn); err != nil {
		return err
	}
	hasV6 := cfg.HasIPv6()
	if hasV6 {
		if err := ensureSysctlValue("/proc/sys/net/ipv6/conf/all/forwarding", "net.ipv6.conf.all.forwarding", run, writeFn); err != nil {
			return err
		}
	}

	egress4 := detectEgressInterface(run)
	egress6 := egress4
	if hasV6 {
		egress6 = detectEgressInterfaceIPv6(run, egress4)
	}
	tunIf := InterfaceName(cfg.InboundID)
	subnetV6 := cfg.EffectiveSubnetIPv6()

	if _, err := lookPath("nft"); err == nil {
		if nErr := ensureNftRules(cfg, tunIf, egress4, egress6, subnetV6, run); nErr != nil {
			return nErr
		}
	} else {
		if _, err := lookPath("iptables"); err == nil {
			ensureIPTablesRules(tunIf, egress4, cfg.Subnet, run)
		}
		if hasV6 {
			if _, err := lookPath("ip6tables"); err == nil {
				ensureIP6TablesRules(cfg, tunIf, egress6, subnetV6, run)
			}
		}
	}
	ensureUFWRules(cfg, tunIf, egress4, true, run, lookPath)
	return nil
}

func cleanupInboundNetworkWith(cfg NetworkConfig, run cmdRunner, lookPath lookPathFn) {
	egress4 := detectEgressInterface(run)
	egress6 := egress4
	if cfg.HasIPv6() {
		egress6 = detectEgressInterfaceIPv6(run, egress4)
	}
	tunIf := InterfaceName(cfg.InboundID)
	subnetV6 := cfg.EffectiveSubnetIPv6()

	if _, err := lookPath("nft"); err == nil {
		cleanupNftRules(cfg.InboundID, run)
	}
	if _, err := lookPath("iptables"); err == nil {
		cleanupIPTablesRules(tunIf, egress4, cfg.Subnet, run)
	}
	if cfg.HasIPv6() {
		if _, err := lookPath("ip6tables"); err == nil {
			cleanupIP6TablesRules(cfg, tunIf, egress6, subnetV6, run)
		}
	}
	ensureUFWRules(cfg, tunIf, egress4, false, run, lookPath)
}

func ensureIPTablesRules(tunIf, egress, subnet string, run cmdRunner) {
	rules := [][]string{
		{"-C", "FORWARD", "-i", tunIf, "-o", egress, "-j", "ACCEPT"},
		{"-C", "FORWARD", "-i", egress, "-o", tunIf, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	adds := [][]string{
		{"-A", "FORWARD", "-i", tunIf, "-o", egress, "-j", "ACCEPT"},
		{"-A", "FORWARD", "-i", egress, "-o", tunIf, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	for i := range rules {
		if _, err := run("iptables", rules[i]...); err != nil {
			if _, addErr := run("iptables", adds[i]...); addErr != nil {
				logger.Warning("openvpn: iptables FORWARD rule failed:", addErr)
			}
		}
	}
	if subnet != "" {
		if _, err := run("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", subnet, "-o", egress, "-j", "MASQUERADE"); err != nil {
			if _, addErr := run("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-o", egress, "-j", "MASQUERADE"); addErr != nil {
				logger.Warning("openvpn: iptables NAT rule failed:", addErr)
			}
		}
	}
}

func cleanupIPTablesRules(tunIf, egress, subnet string, run cmdRunner) {
	_, _ = run("iptables", "-D", "FORWARD", "-i", tunIf, "-o", egress, "-j", "ACCEPT")
	_, _ = run("iptables", "-D", "FORWARD", "-i", egress, "-o", tunIf, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	if subnet != "" {
		_, _ = run("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", subnet, "-o", egress, "-j", "MASQUERADE")
	}
}

func ensureIP6TablesRules(cfg NetworkConfig, tunIf, egress6, subnetV6 string, run cmdRunner) {
	l4Proto := TransportProtocol(cfg.Proto)
	if cfg.Port > 0 && IsIPv6Proto(cfg.Proto) {
		portStr := strconv.Itoa(cfg.Port)
		if _, err := run("ip6tables", "-C", "INPUT", "-p", l4Proto, "--dport", portStr, "-j", "ACCEPT"); err != nil {
			if _, addErr := run("ip6tables", "-A", "INPUT", "-p", l4Proto, "--dport", portStr, "-j", "ACCEPT"); addErr != nil {
				logger.Warning("openvpn: ip6tables INPUT rule failed:", addErr)
			}
		}
	}
	rules := [][]string{
		{"-C", "FORWARD", "-i", tunIf, "-o", egress6, "-j", "ACCEPT"},
		{"-C", "FORWARD", "-i", egress6, "-o", tunIf, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	adds := [][]string{
		{"-A", "FORWARD", "-i", tunIf, "-o", egress6, "-j", "ACCEPT"},
		{"-A", "FORWARD", "-i", egress6, "-o", tunIf, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	for i := range rules {
		if _, err := run("ip6tables", rules[i]...); err != nil {
			if _, addErr := run("ip6tables", adds[i]...); addErr != nil {
				logger.Warning("openvpn: ip6tables FORWARD rule failed:", addErr)
			}
		}
	}
	if subnetV6 != "" {
		if _, err := run("ip6tables", "-t", "nat", "-C", "POSTROUTING", "-s", subnetV6, "-o", egress6, "-j", "MASQUERADE"); err != nil {
			if _, addErr := run("ip6tables", "-t", "nat", "-A", "POSTROUTING", "-s", subnetV6, "-o", egress6, "-j", "MASQUERADE"); addErr != nil {
				logger.Warning("openvpn: ip6tables NAT66 rule failed:", addErr)
			}
		}
	}
}

func cleanupIP6TablesRules(cfg NetworkConfig, tunIf, egress6, subnetV6 string, run cmdRunner) {
	l4Proto := TransportProtocol(cfg.Proto)
	if cfg.Port > 0 && IsIPv6Proto(cfg.Proto) {
		portStr := strconv.Itoa(cfg.Port)
		_, _ = run("ip6tables", "-D", "INPUT", "-p", l4Proto, "--dport", portStr, "-j", "ACCEPT")
	}
	_, _ = run("ip6tables", "-D", "FORWARD", "-i", tunIf, "-o", egress6, "-j", "ACCEPT")
	_, _ = run("ip6tables", "-D", "FORWARD", "-i", egress6, "-o", tunIf, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	if subnetV6 != "" {
		_, _ = run("ip6tables", "-t", "nat", "-D", "POSTROUTING", "-s", subnetV6, "-o", egress6, "-j", "MASQUERADE")
	}
}

func ensureNftChain(family, table, chain, spec string, run cmdRunner) error {
	if _, err := run("nft", "list", "table", family, table); err != nil {
		if _, cErr := run("nft", "add", "table", family, table); cErr != nil {
			return fmt.Errorf("openvpn: create nft table %s %s: %w", family, table, cErr)
		}
	}
	if _, err := run("nft", "list", "chain", family, table, chain); err != nil {
		if _, cErr := run("nft", "add", "chain", family, table, chain, spec); cErr != nil {
			return fmt.Errorf("openvpn: create nft chain %s %s %s: %w", family, table, chain, cErr)
		}
	}
	return nil
}

func ensureNftRules(cfg NetworkConfig, tunIf, egress4, egress6, subnetV6 string, run cmdRunner) error {
	if err := ensureNftChain("inet", nftTableName, "input", "{ type filter hook input priority filter ; policy accept ; }", run); err != nil {
		return err
	}
	if err := ensureNftChain("inet", nftTableName, "forward", "{ type filter hook forward priority filter ; policy accept ; }", run); err != nil {
		return err
	}
	if err := ensureNftChain("ip", nftNatTableName, "postrouting", "{ type nat hook postrouting priority srcnat ; policy accept ; }", run); err != nil {
		return err
	}
	if subnetV6 != "" {
		if err := ensureNftChain("ip6", nftNatTableName, "postrouting", "{ type nat hook postrouting priority srcnat ; policy accept ; }", run); err != nil {
			return err
		}
	}

	cleanupNftRules(cfg.InboundID, run)
	comment := fmt.Sprintf("ovpn-%d", cfg.InboundID)
	quotedTun := fmt.Sprintf("%q", tunIf)
	quotedEgress4 := fmt.Sprintf("%q", egress4)
	quotedComment := fmt.Sprintf("%q", comment)

	if cfg.Port > 0 {
		l4Proto := TransportProtocol(cfg.Proto)
		portStr := strconv.Itoa(cfg.Port)
		var inputArgs []string
		if IsIPv6Proto(cfg.Proto) {
			inputArgs = []string{"add", "rule", "inet", nftTableName, "input", "meta", "nfproto", "ipv6", l4Proto, "dport", portStr, "accept", "comment", quotedComment}
		} else {
			inputArgs = []string{"add", "rule", "inet", nftTableName, "input", l4Proto, "dport", portStr, "accept", "comment", quotedComment}
		}
		if _, err := run("nft", inputArgs...); err != nil {
			return fmt.Errorf("openvpn: add nft input rule: %w", err)
		}
	}

	if _, err := run("nft", "add", "rule", "inet", nftTableName, "forward",
		"iifname", quotedTun, "oifname", quotedEgress4, "accept", "comment", quotedComment); err != nil {
		return fmt.Errorf("openvpn: add nft forward out rule: %w", err)
	}
	if _, err := run("nft", "add", "rule", "inet", nftTableName, "forward",
		"iifname", quotedEgress4, "oifname", quotedTun, "ct", "state", "established,related", "accept", "comment", quotedComment); err != nil {
		return fmt.Errorf("openvpn: add nft forward in rule: %w", err)
	}
	if subnetV6 != "" && egress6 != "" && egress6 != egress4 {
		quotedEgress6 := fmt.Sprintf("%q", egress6)
		if _, err := run("nft", "add", "rule", "inet", nftTableName, "forward",
			"iifname", quotedTun, "oifname", quotedEgress6, "accept", "comment", quotedComment); err != nil {
			return fmt.Errorf("openvpn: add nft ipv6 forward out rule: %w", err)
		}
		if _, err := run("nft", "add", "rule", "inet", nftTableName, "forward",
			"iifname", quotedEgress6, "oifname", quotedTun, "ct", "state", "established,related", "accept", "comment", quotedComment); err != nil {
			return fmt.Errorf("openvpn: add nft ipv6 forward in rule: %w", err)
		}
	}

	if cfg.Subnet != "" {
		if _, err := run("nft", "add", "rule", "ip", nftNatTableName, "postrouting",
			"ip", "saddr", cfg.Subnet, "oifname", quotedEgress4, "masquerade", "comment", quotedComment); err != nil {
			return fmt.Errorf("openvpn: add nft masquerade rule: %w", err)
		}
	}
	if subnetV6 != "" {
		quotedEgress6 := fmt.Sprintf("%q", egress6)
		if _, err := run("nft", "add", "rule", "ip6", nftNatTableName, "postrouting",
			"ip6", "saddr", subnetV6, "oifname", quotedEgress6, "masquerade", "comment", quotedComment); err != nil {
			return fmt.Errorf("openvpn: add nft ipv6 masquerade rule: %w", err)
		}
	}
	return nil
}

func cleanupNftRules(inboundID int, run cmdRunner) {
	comment := fmt.Sprintf("ovpn-%d", inboundID)
	deleteNftMatchingHandles("inet", nftTableName, "input", comment, run)
	deleteNftMatchingHandles("inet", nftTableName, "forward", comment, run)
	deleteNftMatchingHandles("ip", nftNatTableName, "postrouting", comment, run)
	deleteNftMatchingHandles("ip6", nftNatTableName, "postrouting", comment, run)
}

func deleteNftMatchingHandles(family, table, chain, comment string, run cmdRunner) {
	out, err := run("nft", "-a", "list", "chain", family, table, chain)
	if err != nil {
		return
	}
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.Contains(line, fmt.Sprintf("%q", comment)) {
			continue
		}
		idx := strings.LastIndex(line, "# handle ")
		if idx < 0 {
			continue
		}
		handle := strings.TrimSpace(line[idx+len("# handle "):])
		if handle != "" {
			_, _ = run("nft", "delete", "rule", family, table, chain, "handle", handle)
		}
	}
}

func ensureUFWRules(cfg NetworkConfig, tunIf, egress string, allow bool, run cmdRunner, lookPath lookPathFn) {
	if _, err := lookPath("ufw"); err != nil {
		return
	}
	statusOut, err := run("ufw", "status")
	if err != nil || !strings.Contains(statusOut, "Status: active") {
		return
	}
	portSpec := fmt.Sprintf("%d/%s", cfg.Port, TransportProtocol(cfg.Proto))
	if allow {
		if cfg.Port > 0 {
			_, _ = run("ufw", "allow", portSpec)
		}
		_, _ = run("ufw", "route", "allow", "in", "on", tunIf, "out", "on", egress)
		return
	}
	if cfg.Port > 0 {
		_, _ = run("ufw", "delete", "allow", portSpec)
	}
	_, _ = run("ufw", "route", "delete", "allow", "in", "on", tunIf, "out", "on", egress)
}
