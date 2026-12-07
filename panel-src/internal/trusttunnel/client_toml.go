package trusttunnel

import (
	"fmt"
	"strconv"
	"strings"
)

func effectiveClientParams(inst Instance, client ClientSettings, remoteHost string) (hostname, addr, upstream, tlsProfile, randomPrefix string, antiDPI bool) {
	cleanRemote := strings.Trim(strings.TrimSpace(remoteHost), "[]")
	hostname = strings.Trim(strings.TrimSpace(inst.Settings.Hostname), "[]")
	if hostname == "" {
		hostname = cleanRemote
	}
	if cleanRemote == "" {
		cleanRemote = hostname
	}
	addr = FormatHostPort(cleanRemote, inst.Port)

	upstream = inst.Settings.UpstreamProtocol
	if strings.TrimSpace(client.UpstreamProtocol) != "" {
		upstream = NormalizeUpstreamProtocol(client.UpstreamProtocol)
	}
	tlsProfile = inst.Settings.TLSProfile
	if strings.TrimSpace(client.TLSProfile) != "" {
		tlsProfile = NormalizeTLSProfile(client.TLSProfile)
	}
	randomPrefix = inst.Settings.ClientRandomPrefix
	if strings.TrimSpace(client.ClientRandomPrefix) != "" {
		randomPrefix = strings.TrimSpace(client.ClientRandomPrefix)
	}
	antiDPI = inst.Settings.AntiDPI
	if client.AntiDPI != nil {
		antiDPI = *client.AntiDPI
	}
	return
}

func BuildClientDeepLink(inst Instance, client ClientSettings, remoteHost, selfSignedCertPEM string) (string, error) {
	username := client.EffectiveUsername()
	if username == "" || client.Password == "" {
		return "", fmt.Errorf("trusttunnel: client username and password are required")
	}
	hostname, addr, upstream, tlsProfile, randomPrefix, antiDPI := effectiveClientParams(inst, client, remoteHost)
	if hostname == "" {
		return "", fmt.Errorf("trusttunnel: remote host or hostname is required")
	}

	var certDER []byte
	if strings.TrimSpace(selfSignedCertPEM) != "" {
		var err error
		certDER, err = PEMChainToDER(selfSignedCertPEM)
		if err != nil {
			return "", err
		}
	}

	displayName := strings.TrimSpace(inst.Remark)
	if displayName == "" {
		displayName = inst.Tag
	}

	return EncodeDeepLink(DeepLinkConfig{
		Version:            DeepLinkVersion,
		Hostname:           hostname,
		Addresses:          []string{addr},
		CustomSNI:          inst.Settings.CustomSNI,
		HasIPv6:            inst.Settings.IPv6Enabled(),
		Username:           username,
		Password:           client.Password,
		SkipVerification:   false,
		CertificateDER:     certDER,
		UpstreamProtocol:   upstream,
		AntiDPI:            antiDPI,
		ClientRandomPrefix: randomPrefix,
		Name:               displayName,
		DNSUpstreams:       inst.Settings.DNS,
		TLSProfile:         tlsProfile,
	})
}

func RenderClientTOML(inst Instance, client ClientSettings, remoteHost, selfSignedCertPEM string) (string, error) {
	username := client.EffectiveUsername()
	if username == "" || client.Password == "" {
		return "", fmt.Errorf("trusttunnel: client username and password are required")
	}
	hostname, addr, upstream, tlsProfile, randomPrefix, antiDPI := effectiveClientParams(inst, client, remoteHost)
	if hostname == "" {
		return "", fmt.Errorf("trusttunnel: remote host or hostname is required")
	}

	displayName := strings.TrimSpace(inst.Remark)
	if displayName == "" {
		displayName = inst.Tag
	}

	var b strings.Builder
	b.WriteString("# TrustTunnel client endpoint configuration\n")
	if displayName != "" {
		b.WriteString("# " + strings.ReplaceAll(displayName, "\n", " ") + " - " + strings.ReplaceAll(username, "\n", " ") + "\n")
	}
	b.WriteString("hostname = " + QuoteTOML(hostname) + "\n")
	b.WriteString("addresses = [" + QuoteTOML(addr) + "]\n")
	if inst.Settings.CustomSNI != "" {
		b.WriteString("custom_sni = " + QuoteTOML(inst.Settings.CustomSNI) + "\n")
	}
	b.WriteString("has_ipv6 = " + strconv.FormatBool(inst.Settings.IPv6Enabled()) + "\n")
	b.WriteString("username = " + QuoteTOML(username) + "\n")
	b.WriteString("password = " + QuoteTOML(client.Password) + "\n")
	b.WriteString("skip_verification = false\n")
	if trimmedPEM := strings.TrimSpace(selfSignedCertPEM); trimmedPEM != "" {
		// Sanitize triple-quote sequences defensively.
		safePEM := strings.ReplaceAll(trimmedPEM, `"""`, "")
		b.WriteString("certificate = \"\"\"\n" + safePEM + "\n\"\"\"\n")
	}
	b.WriteString("upstream_protocol = " + QuoteTOML(upstream) + "\n")
	b.WriteString("anti_dpi = " + strconv.FormatBool(antiDPI) + "\n")
	if randomPrefix != "" {
		b.WriteString("client_random_prefix = " + QuoteTOML(randomPrefix) + "\n")
	}
	if tlsProfile != "" {
		b.WriteString("tls_profile = " + QuoteTOML(tlsProfile) + "\n")
	}
	if displayName != "" {
		b.WriteString("name = " + QuoteTOML(displayName) + "\n")
	}
	if len(inst.Settings.DNS) > 0 {
		quoted := make([]string, 0, len(inst.Settings.DNS))
		for _, d := range inst.Settings.DNS {
			if strings.TrimSpace(d) != "" {
				quoted = append(quoted, QuoteTOML(strings.TrimSpace(d)))
			}
		}
		if len(quoted) > 0 {
			b.WriteString("dns_upstreams = [" + strings.Join(quoted, ", ") + "]\n")
		}
	}
	return b.String(), nil
}
