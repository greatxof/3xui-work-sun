package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

type TrustTunnelPublicOptions struct {
	Hostname                 string   `json:"hostname,omitempty"`
	CustomSNI                string   `json:"customSni,omitempty"`
	UpstreamProtocol         string   `json:"upstreamProtocol"`
	ListenProtocolsMode      string   `json:"listenProtocolsMode"`
	ForwardMode              string   `json:"forwardMode,omitempty"`
	TLSProfile               string   `json:"tlsProfile"`
	AntiDPI                  bool     `json:"antiDpi"`
	TLSAuthType              string   `json:"tlsAuthType"`
	ClientRandomPrefix       string   `json:"clientRandomPrefix,omitempty"`
	QUICUDPPayloadSize       int      `json:"quicUdpPayloadSize"`
	QUICEnableEarlyData      bool     `json:"quicEnableEarlyData"`
	QUICAllowActiveMigration bool     `json:"quicAllowActiveMigration"`
	ExternalPort             int      `json:"externalPort,omitempty"`
	DNS                      []string `json:"dns"`
	HasIPv6                  bool     `json:"hasIpv6"`
	TLSMode                  string   `json:"tlsMode"`
}

func inboundTrustTunnelOptions(protocol, settings string) *TrustTunnelPublicOptions {
	if protocol != string(model.TrustTunnel) || strings.TrimSpace(settings) == "" {
		return nil
	}
	parsed, err := trusttunnel.ParseSettings(settings)
	if err != nil {
		return nil
	}
	return &TrustTunnelPublicOptions{
		Hostname:                 parsed.Hostname,
		CustomSNI:                parsed.CustomSNI,
		UpstreamProtocol:         parsed.UpstreamProtocol,
		ListenProtocolsMode:      parsed.EffectiveListenProtocolsMode(),
		ForwardMode:              parsed.EffectiveForwardMode(),
		TLSProfile:               parsed.TLSProfile,
		AntiDPI:                  parsed.AntiDPI,
		TLSAuthType:              parsed.EffectiveTLSAuthType(),
		ClientRandomPrefix:       parsed.ClientRandomPrefix,
		QUICUDPPayloadSize:       parsed.EffectiveQUICUDPPayloadSize(),
		QUICEnableEarlyData:      parsed.EffectiveQUICEnableEarlyData(),
		QUICAllowActiveMigration: parsed.EffectiveQUICAllowActiveMigration(),
		ExternalPort:             parsed.ExternalPort,
		DNS:                      parsed.DNS,
		HasIPv6:                  parsed.IPv6Enabled(),
		TLSMode:                  parsed.TLSMode,
	}
}

func (s *InboundService) DesiredTrustTunnelInstances() ([]trusttunnel.Instance, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).
		Where("protocol = ? AND enable = ? AND node_id IS NULL", model.TrustTunnel, true).
		Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	return s.desiredTrustTunnelInstances(db, inbounds)
}

func (s *InboundService) desiredTrustTunnelInstances(db *gorm.DB, inbounds []*model.Inbound) ([]trusttunnel.Instance, error) {
	instances := make([]trusttunnel.Instance, 0, len(inbounds))
	nowMs := time.Now().UnixMilli()
	for _, ib := range inbounds {
		if ib.Protocol != model.TrustTunnel || !ib.Enable || ib.NodeID != nil {
			continue
		}
		inst, ok := trusttunnel.InstanceFromInbound(ib)
		if !ok {
			logger.Warningf("trusttunnel: skipping inbound %d: invalid settings JSON", ib.Id)
			continue
		}
		emails := make([]string, 0, len(inst.Settings.Clients))
		for _, c := range inst.Settings.Clients {
			if c.Email != "" {
				emails = append(emails, c.Email)
			}
		}
		disabled, err := trafficDisabledEmails(db, emails)
		if err != nil {
			return nil, err
		}
		trafficMap, err := loadClientTrafficByEmails(db, emails)
		if err != nil {
			return nil, err
		}

		active := make([]trusttunnel.ClientSettings, 0, len(inst.Settings.Clients))
		for _, c := range inst.Settings.Clients {
			if isTrustTunnelClientBlocked(c, disabled, trafficMap[c.Email], nowMs) {
				continue
			}
			if c.EffectiveUsername() != "" && c.Password != "" {
				active = append(active, c)
			}
		}
		inst.ActiveClients = active
		if inst.Settings.TLSMode == trusttunnel.TLSModeSelfSigned {
			hostname := strings.Trim(strings.TrimSpace(inst.Settings.Hostname), "[]")
			if hostname == "" {
				hostname = strings.Trim(strings.TrimSpace(ib.ShareAddr), "[]")
			}
			if hostname == "" {
				hostname = fmt.Sprintf("tt-%d.local", ib.Id)
			}
			extraSANs := collectTrustTunnelExtraSANs(inst.Settings, ib.ShareAddr)
			if changed, err := trusttunnel.EnsureSelfSignedCert(&inst.Settings, hostname, extraSANs...); err == nil && changed {
				if encoded, mErr := json.MarshalIndent(inst.Settings, "", "  "); mErr == nil {
					if uErr := db.Model(&model.Inbound{}).Where("id = ?", ib.Id).Update("settings", string(encoded)).Error; uErr != nil {
						logger.Warningf("trusttunnel: failed to persist reissued self-signed cert for inbound %d: %v", ib.Id, uErr)
					}
				}
			}
		}
		instances = append(instances, inst)
	}
	return instances, nil
}

func isTrustTunnelClientBlocked(c trusttunnel.ClientSettings, disabled map[string]struct{}, tr xray.ClientTraffic, nowMs int64) bool {
	return isExternalClientBlocked(c.Enable, c.Email, c.TotalGB, c.ExpiryTime, disabled, tr, nowMs)
}

func (s *InboundService) normalizeTrustTunnelSettings(inbound, oldInbound *model.Inbound) error {
	if inbound == nil || inbound.Protocol != model.TrustTunnel {
		return nil
	}
	parsed, err := trusttunnel.ParseSettings(inbound.Settings)
	if err != nil {
		return fmt.Errorf("trusttunnel: invalid settings JSON: %w", err)
	}

	if err := trusttunnel.ValidateInboundSettings(parsed); err != nil {
		return err
	}

	var oldParsed trusttunnel.InboundSettings
	hasOld := false
	if oldInbound != nil && oldInbound.Protocol == model.TrustTunnel && strings.TrimSpace(oldInbound.Settings) != "" {
		if op, oErr := trusttunnel.ParseSettings(oldInbound.Settings); oErr == nil {
			oldParsed = op
			hasOld = true
		}
	}

	if hasOld {
		preserveTrustTunnelServerCert(&parsed, oldParsed)
		preserveTrustTunnelClientCreds(&parsed, oldParsed)
	}

	for i := range parsed.Clients {
		if strings.TrimSpace(parsed.Clients[i].SubID) == "" {
			parsed.Clients[i].SubID = random.NumLower(16)
		}
		if strings.TrimSpace(parsed.Clients[i].ID) == "" {
			parsed.Clients[i].ID = parsed.Clients[i].Email
		}
		if strings.TrimSpace(parsed.Clients[i].Username) == "" {
			parsed.Clients[i].Username = parsed.Clients[i].Email
		}
		if strings.TrimSpace(parsed.Clients[i].Password) == "" {
			pw, pErr := trusttunnel.GenerateClientPassword()
			if pErr != nil {
				return pErr
			}
			parsed.Clients[i].Password = pw
		}
	}

	hostname := parsed.Hostname
	if hostname == "" {
		hostname = resolveOpenVPNRemoteHost(inbound, "")
		if hostname == "" {
			hostname = fmt.Sprintf("tt-%d.local", inbound.Port)
		}
	}
	extraSANs := collectTrustTunnelExtraSANs(parsed, inbound.ShareAddr)
	if _, _, _, rErr := trusttunnel.ResolveServerTLS(&parsed, hostname, trusttunnel.DefaultACMEDir, extraSANs...); rErr != nil {
		// In non-ACME / offline / unit-test environments, fall back to self-signed if mode is auto/self-signed.
		if parsed.TLSMode == trusttunnel.TLSModeAuto || parsed.TLSMode == trusttunnel.TLSModeSelfSigned {
			if _, sErr := trusttunnel.EnsureSelfSignedCert(&parsed, hostname, extraSANs...); sErr != nil {
				return sErr
			}
		} else {
			return rErr
		}
	}

	encoded, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return err
	}
	inbound.Settings = string(encoded)
	return nil
}

func collectTrustTunnelExtraSANs(s trusttunnel.InboundSettings, shareAddr string) []string {
	out := make([]string, 0, 2+len(s.Clients))
	if strings.TrimSpace(s.CustomSNI) != "" {
		out = append(out, strings.TrimSpace(s.CustomSNI))
	}
	if strings.TrimSpace(shareAddr) != "" {
		out = append(out, strings.TrimSpace(shareAddr))
	}
	for _, c := range s.Clients {
		if strings.TrimSpace(c.CustomSNI) != "" {
			out = append(out, strings.TrimSpace(c.CustomSNI))
		}
	}
	return out
}

func preserveTrustTunnelServerCert(dst *trusttunnel.InboundSettings, src trusttunnel.InboundSettings) {
	if dst.ServerCert == "" {
		dst.ServerCert = src.ServerCert
	}
	if dst.ServerKey == "" {
		dst.ServerKey = src.ServerKey
	}
}

func preserveTrustTunnelClientCreds(dst *trusttunnel.InboundSettings, src trusttunnel.InboundSettings) {
	byEmail := make(map[string]trusttunnel.ClientSettings, len(src.Clients))
	for _, c := range src.Clients {
		byEmail[strings.ToLower(c.Email)] = c
	}
	for i := range dst.Clients {
		key := strings.ToLower(dst.Clients[i].Email)
		if prev, ok := byEmail[key]; ok {
			if dst.Clients[i].Password == "" {
				dst.Clients[i].Password = prev.Password
			}
			if dst.Clients[i].Username == "" {
				dst.Clients[i].Username = prev.Username
			}
			if dst.Clients[i].SubID == "" {
				dst.Clients[i].SubID = prev.SubID
			}
		}
	}
}

func prepareTrustTunnelAddedClients(inbound *model.Inbound, clients []model.Client, rawClients []any) error {
	if inbound == nil || inbound.Protocol != model.TrustTunnel {
		return nil
	}
	for i := range clients {
		c := &clients[i]
		if c.ID == "" {
			c.ID = c.Email
		}
		if strings.TrimSpace(c.Username) == "" {
			c.Username = c.Email
		}
		if strings.TrimSpace(c.Password) == "" {
			pw, err := trusttunnel.GenerateClientPassword()
			if err != nil {
				return err
			}
			c.Password = pw
		}
		if i < len(rawClients) {
			if m, ok := rawClients[i].(map[string]any); ok {
				m["id"] = c.ID
				m["username"] = c.Username
				m["password"] = c.Password
				rawClients[i] = m
			}
		}
	}
	return nil
}

func prepareTrustTunnelUpdatedClient(inbound *model.Inbound, oldClient, newClient *model.Client, newMap map[string]any) error {
	if inbound == nil || inbound.Protocol != model.TrustTunnel || oldClient == nil || newClient == nil {
		return nil
	}
	if strings.TrimSpace(newClient.Username) == "" {
		if strings.TrimSpace(oldClient.Username) != "" {
			newClient.Username = oldClient.Username
		} else {
			newClient.Username = newClient.Email
		}
	}
	if strings.TrimSpace(newClient.Password) == "" {
		if strings.TrimSpace(oldClient.Password) != "" {
			newClient.Password = oldClient.Password
		} else {
			pw, err := trusttunnel.GenerateClientPassword()
			if err != nil {
				return err
			}
			newClient.Password = pw
		}
	}
	if newMap != nil {
		newMap["username"] = newClient.Username
		newMap["password"] = newClient.Password
	}
	return nil
}

func (s *InboundService) applyLocalTrustTunnel(inboundID int) {
	inbound, err := s.GetInbound(inboundID)
	if err != nil || inbound == nil || inbound.Protocol != model.TrustTunnel || inbound.NodeID != nil {
		return
	}
	mgr := trusttunnel.GetManager()
	if !inbound.Enable {
		mgr.Remove(inboundID)
		if inst, ok := trusttunnel.InstanceFromInbound(inbound); ok && inst.Settings.EffectiveForwardMode() == trusttunnel.ForwardModeSocks5 {
			isNeedXrayRestart.Store(true)
		}
		return
	}
	instances, err := s.desiredTrustTunnelInstances(database.GetDB(), []*model.Inbound{inbound})
	if err != nil || len(instances) == 0 {
		return
	}
	if err := mgr.Ensure(instances[0]); err != nil {
		logger.Warning("trusttunnel: apply local inbound", inboundID, "failed:", err)
	}
	if instances[0].Settings.EffectiveForwardMode() == trusttunnel.ForwardModeSocks5 {
		isNeedXrayRestart.Store(true)
	}
}

type TrustTunnelClientExport struct {
	Email    string `json:"email"`
	Username string `json:"username"`
	DeepLink string `json:"deepLink"`
	Toml     string `json:"toml"`
}

func (s *InboundService) ExportTrustTunnelClient(inboundID int, email, requestHost string) (*TrustTunnelClientExport, int, error) {
	inbound, err := s.GetInbound(inboundID)
	if err != nil || inbound == nil {
		return nil, http.StatusNotFound, fmt.Errorf("inbound not found")
	}
	if inbound.Protocol != model.TrustTunnel {
		return nil, http.StatusBadRequest, fmt.Errorf("inbound %d is not TrustTunnel", inboundID)
	}
	if !inbound.Enable {
		return nil, http.StatusForbidden, fmt.Errorf("inbound is disabled")
	}
	inst, ok := trusttunnel.InstanceFromInbound(inbound)
	if !ok {
		return nil, http.StatusInternalServerError, fmt.Errorf("invalid TrustTunnel settings")
	}
	db := database.GetDB()
	nowMs := time.Now().UnixMilli()
	for _, client := range inst.Settings.Clients {
		if !strings.EqualFold(client.Email, email) && !strings.EqualFold(client.EffectiveUsername(), email) {
			continue
		}
		disabled, err := trafficDisabledEmails(db, []string{client.Email})
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		trafficMap, err := loadClientTrafficByEmails(db, []string{client.Email})
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		if isTrustTunnelClientBlocked(client, disabled, trafficMap[client.Email], nowMs) {
			return nil, http.StatusForbidden, fmt.Errorf("client is disabled or expired")
		}
		host := resolveOpenVPNRemoteHost(inbound, requestHost)
		hostname := inst.Settings.Hostname
		if hostname == "" {
			hostname = host
		}
		extraSANs := collectTrustTunnelExtraSANs(inst.Settings, inbound.ShareAddr)
		certPEM := trusttunnel.ResolveClientEmbedCertPEM(&inst.Settings, hostname, trusttunnel.DefaultACMEDir, extraSANs...)
		deepLink, err := trusttunnel.BuildClientDeepLink(inst, client, host, certPEM)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		tomlStr, err := trusttunnel.RenderClientTOML(inst, client, host, certPEM)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		return &TrustTunnelClientExport{
			Email:    client.Email,
			Username: client.EffectiveUsername(),
			DeepLink: deepLink,
			Toml:     tomlStr,
		}, http.StatusOK, nil
	}
	return nil, http.StatusNotFound, fmt.Errorf("client not found")
}
