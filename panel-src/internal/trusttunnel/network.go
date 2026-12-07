package trusttunnel

import (
	"fmt"
	"strconv"
	"strings"
)

type cmdRunner func(name string, args ...string) (string, error)
type lookPathFn func(file string) (string, error)

const (
	nftTableName = "xui_trusttunnel"
)

type NetworkConfig struct {
	InboundID           int
	Port                int
	Listen              string
	ListenProtocolsMode string
}

func firewallProtocols(mode string) []string {
	switch NormalizeListenProtocolsMode(mode) {
	case ListenProtocolsHTTP2Only:
		return []string{"tcp"}
	case ListenProtocolsQUICOnly:
		return []string{"udp"}
	default:
		return []string{"tcp", "udp"}
	}
}

func firewallComment(inboundID int) string {
	return fmt.Sprintf("tt-%d", inboundID)
}

func setupInboundNetworkWith(cfg NetworkConfig, run cmdRunner, lookPath lookPathFn) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return fmt.Errorf("trusttunnel: invalid port %d", cfg.Port)
	}
	// Loopback listeners (e.g. 127.0.0.1:19445 behind Nginx stream :443) must NOT open external firewall ports.
	if IsLoopbackListen(cfg.Listen) {
		cleanupInboundNetworkWith(cfg, run, lookPath)
		return nil
	}
	if _, err := lookPath("nft"); err == nil {
		return setupNftFirewall(cfg, run)
	}
	if _, err := lookPath("ufw"); err == nil {
		return setupUfwFirewall(cfg, run)
	}
	return setupIptablesFirewall(cfg, run, lookPath)
}

func cleanupInboundNetworkWith(cfg NetworkConfig, run cmdRunner, lookPath lookPathFn) {
	if _, err := lookPath("nft"); err == nil {
		cleanupNftByComment(cfg.InboundID, run)
		return
	}
	if _, err := lookPath("ufw"); err == nil && cfg.Port > 0 {
		portStr := strconv.Itoa(cfg.Port)
		_, _ = run("ufw", "delete", "allow", portStr+"/tcp")
		_, _ = run("ufw", "delete", "allow", portStr+"/udp")
		return
	}
	cleanupIptablesFirewall(cfg, run, lookPath)
}

func setupNftFirewall(cfg NetworkConfig, run cmdRunner) error {
	if _, err := run("nft", "add", "table", "inet", nftTableName); err != nil {
		return fmt.Errorf("trusttunnel: nft add table: %w", err)
	}
	if _, err := run("nft", "add", "chain", "inet", nftTableName, "input", "{ type filter hook input priority 0; policy accept; }"); err != nil {
		// Chain may already exist; ignore duplicate error if list succeeds.
		if _, listErr := run("nft", "list", "chain", "inet", nftTableName, "input"); listErr != nil {
			return fmt.Errorf("trusttunnel: nft add chain: %w", err)
		}
	}
	cleanupNftByComment(cfg.InboundID, run)

	portStr := strconv.Itoa(cfg.Port)
	comment := firewallComment(cfg.InboundID)
	for _, proto := range firewallProtocols(cfg.ListenProtocolsMode) {
		if _, err := run("nft", "add", "rule", "inet", nftTableName, "input", proto, "dport", portStr, "accept", "comment", comment); err != nil {
			return fmt.Errorf("trusttunnel: nft add %s rule: %w", proto, err)
		}
	}
	return nil
}

func cleanupNftByComment(inboundID int, run cmdRunner) {
	out, err := run("nft", "-a", "list", "chain", "inet", nftTableName, "input")
	if err != nil {
		return
	}
	needle := fmt.Sprintf(`comment "%s"`, firewallComment(inboundID))
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, needle) {
			continue
		}
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "handle" {
				handle := strings.TrimSpace(fields[i+1])
				if _, convErr := strconv.Atoi(handle); convErr == nil {
					_, _ = run("nft", "delete", "rule", "inet", nftTableName, "input", "handle", handle)
				}
			}
		}
	}
}

func setupUfwFirewall(cfg NetworkConfig, run cmdRunner) error {
	portStr := strconv.Itoa(cfg.Port)
	comment := firewallComment(cfg.InboundID)
	for _, proto := range firewallProtocols(cfg.ListenProtocolsMode) {
		if _, err := run("ufw", "allow", portStr+"/"+proto, "comment", comment); err != nil {
			return fmt.Errorf("trusttunnel: ufw allow %s/%s: %w", portStr, proto, err)
		}
	}
	return nil
}

func setupIptablesFirewall(cfg NetworkConfig, run cmdRunner, lookPath lookPathFn) error {
	portStr := strconv.Itoa(cfg.Port)
	comment := firewallComment(cfg.InboundID)
	bins := []string{"iptables"}
	if IsIPv6Listen(cfg.Listen) || strings.TrimSpace(cfg.Listen) == "" {
		bins = append(bins, "ip6tables")
	}
	for _, bin := range bins {
		if _, err := lookPath(bin); err != nil {
			continue
		}
		for _, proto := range firewallProtocols(cfg.ListenProtocolsMode) {
			if _, checkErr := run(bin, "-C", "INPUT", "-p", proto, "--dport", portStr, "-m", "comment", "--comment", comment, "-j", "ACCEPT"); checkErr != nil {
				_, _ = run(bin, "-I", "INPUT", "-p", proto, "--dport", portStr, "-m", "comment", "--comment", comment, "-j", "ACCEPT")
			}
		}
	}
	return nil
}

func cleanupIptablesFirewall(cfg NetworkConfig, run cmdRunner, lookPath lookPathFn) {
	if cfg.Port <= 0 {
		return
	}
	portStr := strconv.Itoa(cfg.Port)
	comment := firewallComment(cfg.InboundID)
	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := lookPath(bin); err != nil {
			continue
		}
		for _, proto := range []string{"tcp", "udp"} {
			_, _ = run(bin, "-D", "INPUT", "-p", proto, "--dport", portStr, "-m", "comment", "--comment", comment, "-j", "ACCEPT")
		}
	}
}
