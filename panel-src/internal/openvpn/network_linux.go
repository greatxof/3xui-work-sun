//go:build linux

package openvpn

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
)

const nftTableName = "xui_openvpn"

type cmdRunner func(name string, args ...string) (string, error)

func defaultCmdRunner(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func ensureIPForward(run cmdRunner) error {
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err == nil {
		return nil
	}
	if _, err := run("sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		return fmt.Errorf("openvpn: enable ip_forward: %w", err)
	}
	return nil
}

func detectEgressInterface(run cmdRunner) string {
	out, err := run("ip", "-4", "route", "show", "default")
	if err == nil {
		for line := range strings.SplitSeq(out, "\n") {
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "dev" {
					return fields[i+1]
				}
			}
		}
	}
	return "eth0"
}

func SetupInboundNetwork(inboundID, port int, subnet string, run cmdRunner) error {
	if run == nil {
		run = defaultCmdRunner
	}
	if err := ensureIPForward(run); err != nil {
		return err
	}
	egress := detectEgressInterface(run)
	tunIf := InterfaceName(inboundID)

	if _, err := exec.LookPath("iptables"); err == nil {
		ensureIPTablesRules(tunIf, egress, subnet, run)
	} else if _, err := exec.LookPath("nft"); err == nil {
		if nErr := ensureNftRules(inboundID, tunIf, egress, subnet, run); nErr != nil {
			return nErr
		}
	}
	ensureUFWRules(inboundID, port, tunIf, egress, true, run)
	return nil
}

func CleanupInboundNetwork(inboundID, port int, subnet string, run cmdRunner) {
	if run == nil {
		run = defaultCmdRunner
	}
	egress := detectEgressInterface(run)
	tunIf := InterfaceName(inboundID)
	if _, err := exec.LookPath("iptables"); err == nil {
		cleanupIPTablesRules(tunIf, egress, subnet, run)
	}
	if _, err := exec.LookPath("nft"); err == nil {
		cleanupNftRules(inboundID, run)
	}
	ensureUFWRules(inboundID, port, tunIf, egress, false, run)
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
	if _, err := run("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", subnet, "-o", egress, "-j", "MASQUERADE"); err != nil {
		if _, addErr := run("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-o", egress, "-j", "MASQUERADE"); addErr != nil {
			logger.Warning("openvpn: iptables NAT rule failed:", addErr)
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

func ensureNftRules(inboundID int, tunIf, egress, subnet string, run cmdRunner) error {
	if _, err := run("nft", "list", "table", "inet", nftTableName); err != nil {
		if _, cErr := run("nft", "add", "table", "inet", nftTableName); cErr != nil {
			return fmt.Errorf("openvpn: create nft table: %w", cErr)
		}
	}
	if _, err := run("nft", "list", "chain", "inet", nftTableName, "forward"); err != nil {
		if _, cErr := run("nft", "add", "chain", "inet", nftTableName, "forward", "{ type filter hook forward priority filter ; policy accept ; }"); cErr != nil {
			return fmt.Errorf("openvpn: create nft forward chain: %w", cErr)
		}
	}
	if _, err := run("nft", "list", "chain", "ip", "xui_openvpn_nat", "postrouting"); err != nil {
		_, _ = run("nft", "add", "table", "ip", "xui_openvpn_nat")
		if _, cErr := run("nft", "add", "chain", "ip", "xui_openvpn_nat", "postrouting", "{ type nat hook postrouting priority srcnat ; policy accept ; }"); cErr != nil {
			return fmt.Errorf("openvpn: create nft postrouting chain: %w", cErr)
		}
	}

	cleanupNftRules(inboundID, run)
	comment := fmt.Sprintf("ovpn-%d", inboundID)
	quotedTun := fmt.Sprintf("%q", tunIf)
	quotedEgress := fmt.Sprintf("%q", egress)
	quotedComment := fmt.Sprintf("%q", comment)
	if _, err := run("nft", "add", "rule", "inet", nftTableName, "forward",
		"iifname", quotedTun, "oifname", quotedEgress, "accept", "comment", quotedComment); err != nil {
		return fmt.Errorf("openvpn: add nft forward out rule: %w", err)
	}
	if _, err := run("nft", "add", "rule", "inet", nftTableName, "forward",
		"iifname", quotedEgress, "oifname", quotedTun, "ct", "state", "established,related", "accept", "comment", quotedComment); err != nil {
		return fmt.Errorf("openvpn: add nft forward in rule: %w", err)
	}
	if _, err := run("nft", "add", "rule", "ip", "xui_openvpn_nat", "postrouting",
		"ip", "saddr", subnet, "oifname", quotedEgress, "masquerade", "comment", quotedComment); err != nil {
		return fmt.Errorf("openvpn: add nft masquerade rule: %w", err)
	}
	return nil
}

func cleanupNftRules(inboundID int, run cmdRunner) {
	comment := fmt.Sprintf("ovpn-%d", inboundID)
	deleteNftMatchingHandles("inet", nftTableName, "forward", comment, run)
	deleteNftMatchingHandles("ip", "xui_openvpn_nat", "postrouting", comment, run)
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

func ensureUFWRules(inboundID, port int, tunIf, egress string, allow bool, run cmdRunner) {
	if _, err := exec.LookPath("ufw"); err != nil {
		return
	}
	statusOut, err := run("ufw", "status")
	if err != nil || !strings.Contains(statusOut, "Status: active") {
		return
	}
	portSpec := fmt.Sprintf("%d/udp", port)
	if allow {
		if port > 0 {
			_, _ = run("ufw", "allow", portSpec)
		}
		_, _ = run("ufw", "route", "allow", "in", "on", tunIf, "out", "on", egress)
		return
	}
	if port > 0 {
		_, _ = run("ufw", "delete", "allow", portSpec)
	}
	_, _ = run("ufw", "route", "delete", "allow", "in", "on", tunIf, "out", "on", egress)
	_ = inboundID
}
