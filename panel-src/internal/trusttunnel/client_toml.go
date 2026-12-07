package trusttunnel

import (
	"fmt"
	"strconv"
	"strings"
)

type resolvedClientParams struct {
	hostname            string
	addr                string
	customSNI           string
	upstream            string
	tlsProfile          string
	clientRandomPrefix  string
	clientRandomAuthKey string
	antiDPI             bool
}

func effectiveClientParams(inst Instance, client ClientSettings, remoteHost string) resolvedClientParams {
	cleanRemote := strings.Trim(strings.TrimSpace(remoteHost), "[]")
	hostname := strings.Trim(strings.TrimSpace(inst.Settings.Hostname), "[]")
	if hostname == "" {
		hostname = cleanRemote
	}
	if cleanRemote == "" {
		cleanRemote = hostname
	}
	exportPort := inst.Port
	if inst.Settings.ExternalPort > 0 && inst.Settings.ExternalPort <= 65535 {
		exportPort = inst.Settings.ExternalPort
	}
	addr := FormatHostPort(cleanRemote, exportPort)

	customSNI := strings.TrimSpace(inst.Settings.CustomSNI)
	if strings.TrimSpace(client.CustomSNI) != "" {
		customSNI = strings.TrimSpace(client.CustomSNI)
	}

	upstream := inst.Settings.UpstreamProtocol
	if strings.TrimSpace(client.UpstreamProtocol) != "" {
		upstream = NormalizeUpstreamProtocol(client.UpstreamProtocol)
	}
	tlsProfile := inst.Settings.TLSProfile
	if strings.TrimSpace(client.TLSProfile) != "" {
		tlsProfile = NormalizeTLSProfile(client.TLSProfile)
	}
	_, randomPrefix, randomAuthKey := EffectiveClientTLSAuth(inst.Settings, client)
	antiDPI := inst.Settings.AntiDPI
	if client.AntiDPI != nil {
		antiDPI = *client.AntiDPI
	}
	return resolvedClientParams{
		hostname:            hostname,
		addr:                addr,
		customSNI:           customSNI,
		upstream:            upstream,
		tlsProfile:          tlsProfile,
		clientRandomPrefix:  randomPrefix,
		clientRandomAuthKey: randomAuthKey,
		antiDPI:             antiDPI,
	}
}

func BuildClientDeepLink(inst Instance, client ClientSettings, remoteHost, selfSignedCertPEM string) (string, error) {
	username := client.EffectiveUsername()
	if username == "" || client.Password == "" {
		return "", fmt.Errorf("trusttunnel: client username and password are required")
	}
	params := effectiveClientParams(inst, client, remoteHost)
	if params.hostname == "" {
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
		Version:             DeepLinkVersion,
		Hostname:            params.hostname,
		Addresses:           []string{params.addr},
		CustomSNI:           params.customSNI,
		HasIPv6:             inst.Settings.IPv6Enabled(),
		Username:            username,
		Password:            client.Password,
		SkipVerification:    false,
		CertificateDER:      certDER,
		UpstreamProtocol:    params.upstream,
		AntiDPI:             params.antiDPI,
		ClientRandomPrefix:  params.clientRandomPrefix,
		ClientRandomAuthKey: params.clientRandomAuthKey,
		Name:                displayName,
		DNSUpstreams:        inst.Settings.DNS,
		TLSProfile:          params.tlsProfile,
	})
}

func RenderClientTOML(inst Instance, client ClientSettings, remoteHost, selfSignedCertPEM string) (string, error) {
	username := client.EffectiveUsername()
	if username == "" || client.Password == "" {
		return "", fmt.Errorf("trusttunnel: client username and password are required")
	}
	params := effectiveClientParams(inst, client, remoteHost)
	if params.hostname == "" {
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
	b.WriteString("hostname = " + QuoteTOML(params.hostname) + "\n")
	b.WriteString("addresses = [" + QuoteTOML(params.addr) + "]\n")
	if params.customSNI != "" {
		b.WriteString("custom_sni = " + QuoteTOML(params.customSNI) + "\n")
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
	b.WriteString("upstream_protocol = " + QuoteTOML(params.upstream) + "\n")
	b.WriteString("anti_dpi = " + strconv.FormatBool(params.antiDPI) + "\n")
	if params.clientRandomAuthKey != "" {
		b.WriteString("client_random_auth_key = " + QuoteTOML(params.clientRandomAuthKey) + "\n")
	} else if params.clientRandomPrefix != "" {
		b.WriteString("client_random_prefix = " + QuoteTOML(params.clientRandomPrefix) + "\n")
	}
	if params.tlsProfile != "" {
		b.WriteString("tls_profile = " + QuoteTOML(params.tlsProfile) + "\n")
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
