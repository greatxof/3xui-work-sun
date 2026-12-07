package service

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/util/random"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

type OpenVPNPublicOptions struct {
	Proto       string   `json:"proto,omitempty"`
	Subnet      string   `json:"subnet"`
	SubnetIPv6  string   `json:"subnetIpv6,omitempty"`
	DNS         []string `json:"dns"`
	DNS6        []string `json:"dns6,omitempty"`
	TLSMode     string   `json:"tlsMode"`
	DataCiphers string   `json:"dataCiphers"`
}

func inboundOpenVPNOptions(protocol, settings string) *OpenVPNPublicOptions {
	if protocol != string(model.OpenVPN) || strings.TrimSpace(settings) == "" {
		return nil
	}
	parsed, err := openvpn.ParseSettings(settings)
	if err != nil {
		return nil
	}
	return &OpenVPNPublicOptions{
		Proto:       parsed.Proto,
		Subnet:      parsed.Subnet,
		SubnetIPv6:  parsed.SubnetIPv6,
		DNS:         parsed.DNS,
		DNS6:        parsed.DNS6,
		TLSMode:     parsed.TLSMode,
		DataCiphers: parsed.DataCiphers,
	}
}

func (s *InboundService) DesiredOpenVPNInstances() ([]openvpn.Instance, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).
		Where("protocol = ? AND enable = ? AND node_id IS NULL", model.OpenVPN, true).
		Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	return s.desiredOpenVPNInstances(db, inbounds)
}

func (s *InboundService) desiredOpenVPNInstances(db *gorm.DB, inbounds []*model.Inbound) ([]openvpn.Instance, error) {
	instances := make([]openvpn.Instance, 0, len(inbounds))
	nowMs := time.Now().UnixMilli()
	for _, ib := range inbounds {
		if ib.Protocol != model.OpenVPN || !ib.Enable || ib.NodeID != nil {
			continue
		}
		inst, ok := openvpn.InstanceFromInbound(ib)
		if !ok {
			logger.Warningf("openvpn: skipping inbound %d: invalid settings JSON", ib.Id)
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

		active := make([]openvpn.ClientSettings, 0, len(inst.Settings.Clients))
		revoked := append([]string(nil), inst.Settings.RevokedSerials...)
		for _, c := range inst.Settings.Clients {
			if isOpenVPNClientRevoked(c, disabled, trafficMap[c.Email], nowMs) {
				if c.Serial != "" {
					revoked = append(revoked, c.Serial)
				}
				continue
			}
			active = append(active, c)
		}
		inst.ActiveClients = active
		inst.RevokedSerials = openvpn.DedupeSerials(revoked)
		instances = append(instances, inst)
	}
	return instances, nil
}

func loadClientTrafficByEmails(db *gorm.DB, emails []string) (map[string]xray.ClientTraffic, error) {
	out := make(map[string]xray.ClientTraffic, len(emails))
	if len(emails) == 0 {
		return out, nil
	}
	var rows []xray.ClientTraffic
	if err := db.Model(&xray.ClientTraffic{}).Where("email IN ?", emails).Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.Email] = r
	}
	return out, nil
}

func isOpenVPNClientRevoked(c openvpn.ClientSettings, disabled map[string]struct{}, tr xray.ClientTraffic, nowMs int64) bool {
	return isExternalClientBlocked(c.Enable, c.Email, c.TotalGB, c.ExpiryTime, disabled, tr, nowMs)
}

func isExternalClientBlocked(enable bool, email string, totalGB, expiryTime int64, disabled map[string]struct{}, tr xray.ClientTraffic, nowMs int64) bool {
	if !enable {
		return true
	}
	if _, off := disabled[email]; off {
		return true
	}
	if tr.Id > 0 && !tr.Enable {
		return true
	}
	expiry := expiryTime
	if tr.ExpiryTime > 0 {
		expiry = tr.ExpiryTime
	}
	if expiry > 0 && expiry <= nowMs {
		return true
	}
	total := totalGB
	if tr.Total > 0 {
		total = tr.Total
	}
	return total > 0 && (tr.Up+tr.Down) >= total
}

func (s *InboundService) normalizeOpenVPNSettings(inbound, oldInbound *model.Inbound) ([]string, error) {
	if inbound == nil || inbound.Protocol != model.OpenVPN {
		return nil, nil
	}
	parsed, err := openvpn.ParseSettings(inbound.Settings)
	if err != nil {
		return nil, fmt.Errorf("openvpn: invalid settings JSON: %w", err)
	}

	var oldParsed openvpn.InboundSettings
	hasOld := false
	if oldInbound != nil && oldInbound.Protocol == model.OpenVPN && strings.TrimSpace(oldInbound.Settings) != "" {
		if op, oErr := openvpn.ParseSettings(oldInbound.Settings); oErr == nil {
			oldParsed = op
			hasOld = true
		}
	}

	if hasOld {
		preserveOpenVPNServerPKI(&parsed, oldParsed)
		preserveOpenVPNClientCerts(&parsed, oldParsed)
	}

	for i := range parsed.Clients {
		if strings.TrimSpace(parsed.Clients[i].SubID) == "" {
			parsed.Clients[i].SubID = random.NumLower(16)
		}
		if strings.TrimSpace(parsed.Clients[i].ID) == "" {
			parsed.Clients[i].ID = parsed.Clients[i].Email
		}
	}

	commonName := inbound.Tag
	if commonName == "" {
		commonName = fmt.Sprintf("ovpn-%d", inbound.Port)
	}
	if _, err := openvpn.EnsureInboundPKI(&parsed, commonName); err != nil {
		return nil, err
	}

	killedCNs := collectOpenVPNKilledCNs(parsed, oldParsed, hasOld)
	encoded, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return nil, err
	}
	inbound.Settings = string(encoded)
	return killedCNs, nil
}

func preserveOpenVPNServerPKI(dst *openvpn.InboundSettings, src openvpn.InboundSettings) {
	if dst.CACert == "" {
		dst.CACert = src.CACert
	}
	if dst.CAKey == "" {
		dst.CAKey = src.CAKey
	}
	if dst.ServerCert == "" {
		dst.ServerCert = src.ServerCert
	}
	if dst.ServerKey == "" {
		dst.ServerKey = src.ServerKey
	}
	if dst.TLSKey == "" {
		dst.TLSKey = src.TLSKey
	}
	if len(dst.RevokedSerials) == 0 && len(src.RevokedSerials) > 0 {
		dst.RevokedSerials = append([]string(nil), src.RevokedSerials...)
	}
}

func preserveOpenVPNClientCerts(dst *openvpn.InboundSettings, src openvpn.InboundSettings) {
	byEmail := make(map[string]openvpn.ClientSettings, len(src.Clients))
	for _, c := range src.Clients {
		byEmail[strings.ToLower(c.Email)] = c
	}
	newSet := make(map[string]struct{}, len(dst.Clients))
	for i := range dst.Clients {
		key := strings.ToLower(dst.Clients[i].Email)
		newSet[key] = struct{}{}
		if prev, ok := byEmail[key]; ok {
			if dst.Clients[i].Serial == "" {
				dst.Clients[i].Serial = prev.Serial
			}
			if dst.Clients[i].Cert == "" {
				dst.Clients[i].Cert = prev.Cert
			}
			if dst.Clients[i].Key == "" {
				dst.Clients[i].Key = prev.Key
			}
			if dst.Clients[i].SubID == "" {
				dst.Clients[i].SubID = prev.SubID
			}
		}
	}
	revoked := append([]string(nil), dst.RevokedSerials...)
	for key, prev := range byEmail {
		if _, stillPresent := newSet[key]; !stillPresent && prev.Serial != "" {
			revoked = append(revoked, prev.Serial)
		}
	}
	dst.RevokedSerials = openvpn.DedupeSerials(revoked)
}

func collectOpenVPNKilledCNs(next, prev openvpn.InboundSettings, hasOld bool) []string {
	if !hasOld {
		return nil
	}
	nextByEmail := make(map[string]openvpn.ClientSettings, len(next.Clients))
	for _, c := range next.Clients {
		nextByEmail[strings.ToLower(c.Email)] = c
	}
	var killed []string
	for _, oldC := range prev.Clients {
		if !oldC.Enable {
			continue
		}
		cur, exists := nextByEmail[strings.ToLower(oldC.Email)]
		if !exists || !cur.Enable {
			killed = append(killed, oldC.Email)
		}
	}
	return killed
}

func prepareOpenVPNAddedClients(inbound *model.Inbound, clients []model.Client, rawClients []any) error {
	if inbound == nil || inbound.Protocol != model.OpenVPN {
		return nil
	}
	parsed, err := openvpn.ParseSettings(inbound.Settings)
	if err != nil {
		return err
	}
	if _, err := openvpn.EnsureInboundPKI(&parsed, inbound.Tag); err != nil {
		return err
	}
	for i := range clients {
		c := &clients[i]
		if c.Cert == "" || c.Key == "" || c.Serial == "" {
			serial, certPEM, keyPEM, certErr := openvpn.GenerateClientCert(parsed.CACert, parsed.CAKey, c.Email)
			if certErr != nil {
				return certErr
			}
			c.Serial = serial
			c.Cert = certPEM
			c.Key = keyPEM
		}
		if c.ID == "" {
			c.ID = c.Email
		}
		if i < len(rawClients) {
			if m, ok := rawClients[i].(map[string]any); ok {
				m["serial"] = c.Serial
				m["cert"] = c.Cert
				m["key"] = c.Key
				if c.ID != "" {
					m["id"] = c.ID
				}
				rawClients[i] = m
			}
		}
	}
	return nil
}

func prepareOpenVPNUpdatedClient(inbound *model.Inbound, oldClient, newClient *model.Client, newMap map[string]any) error {
	if inbound == nil || inbound.Protocol != model.OpenVPN || oldClient == nil || newClient == nil {
		return nil
	}
	if newClient.Serial == "" {
		newClient.Serial = oldClient.Serial
	}
	if newClient.Cert == "" {
		newClient.Cert = oldClient.Cert
	}
	if newClient.Key == "" {
		newClient.Key = oldClient.Key
	}
	if newClient.Serial == "" || newClient.Cert == "" || newClient.Key == "" {
		parsed, err := openvpn.ParseSettings(inbound.Settings)
		if err != nil {
			return err
		}
		if _, err := openvpn.EnsureInboundPKI(&parsed, inbound.Tag); err != nil {
			return err
		}
		serial, certPEM, keyPEM, err := openvpn.GenerateClientCert(parsed.CACert, parsed.CAKey, newClient.Email)
		if err != nil {
			return err
		}
		newClient.Serial = serial
		newClient.Cert = certPEM
		newClient.Key = keyPEM
	}
	if newMap != nil {
		newMap["serial"] = newClient.Serial
		newMap["cert"] = newClient.Cert
		newMap["key"] = newClient.Key
	}
	return nil
}

func recordOpenVPNRevokedSerials(settings map[string]any, removedClients []any) {
	if settings == nil || len(removedClients) == 0 {
		return
	}
	var existing []string
	if rawList, ok := settings["revokedSerials"].([]any); ok {
		for _, item := range rawList {
			if s, ok2 := item.(string); ok2 && strings.TrimSpace(s) != "" {
				existing = append(existing, s)
			}
		}
	}
	for _, rc := range removedClients {
		if m, ok := rc.(map[string]any); ok {
			if serial, ok2 := m["serial"].(string); ok2 && strings.TrimSpace(serial) != "" {
				existing = append(existing, serial)
			}
		}
	}
	deduped := openvpn.DedupeSerials(existing)
	if len(deduped) > 0 {
		settings["revokedSerials"] = deduped
	}
}

func (s *InboundService) applyLocalOpenVPN(inboundID int, killedCNs ...string) {
	inbound, err := s.GetInbound(inboundID)
	if err != nil || inbound == nil || inbound.Protocol != model.OpenVPN || inbound.NodeID != nil {
		return
	}
	mgr := openvpn.GetManager()
	if !inbound.Enable {
		mgr.Remove(inboundID)
		return
	}
	instances, err := s.desiredOpenVPNInstances(database.GetDB(), []*model.Inbound{inbound})
	if err != nil || len(instances) == 0 {
		return
	}
	if err := mgr.Ensure(instances[0]); err != nil {
		logger.Warning("openvpn: apply local inbound", inboundID, "failed:", err)
	}
	if len(killedCNs) > 0 {
		mgr.KillClients(inboundID, killedCNs)
	}
}

func (s *InboundService) ExportOpenVPNProfile(inboundID int, email, requestHost string) (string, string, int, error) {
	return s.ExportOpenVPNProfileWithOptions(inboundID, email, requestHost, openvpn.ClientProfileOptions{})
}

func (s *InboundService) ExportOpenVPNProfileWithOptions(inboundID int, email, requestHost string, opts openvpn.ClientProfileOptions) (string, string, int, error) {
	inbound, err := s.GetInbound(inboundID)
	if err != nil || inbound == nil {
		return "", "", http.StatusNotFound, fmt.Errorf("inbound not found")
	}
	if inbound.Protocol != model.OpenVPN {
		return "", "", http.StatusBadRequest, fmt.Errorf("inbound %d is not OpenVPN", inboundID)
	}
	if !inbound.Enable {
		return "", "", http.StatusForbidden, fmt.Errorf("inbound is disabled")
	}
	inst, ok := openvpn.InstanceFromInbound(inbound)
	if !ok {
		return "", "", http.StatusInternalServerError, fmt.Errorf("invalid OpenVPN settings")
	}
	db := database.GetDB()
	nowMs := time.Now().UnixMilli()
	for _, client := range inst.Settings.Clients {
		if !strings.EqualFold(client.Email, email) {
			continue
		}
		disabled, err := trafficDisabledEmails(db, []string{client.Email})
		if err != nil {
			return "", "", http.StatusInternalServerError, err
		}
		trafficMap, err := loadClientTrafficByEmails(db, []string{client.Email})
		if err != nil {
			return "", "", http.StatusInternalServerError, err
		}
		if isOpenVPNClientRevoked(client, disabled, trafficMap[client.Email], nowMs) {
			return "", "", http.StatusForbidden, fmt.Errorf("client is disabled or expired")
		}
		host := resolveOpenVPNRemoteHost(inbound, requestHost)
		profile, err := openvpn.RenderClientProfileWithOptions(inst, client, host, opts)
		if err != nil {
			return "", "", http.StatusBadRequest, err
		}
		return client.Email, profile, http.StatusOK, nil
	}
	return "", "", http.StatusNotFound, fmt.Errorf("client not found")
}

func resolveOpenVPNRemoteHost(inbound *model.Inbound, fallbackHost string) string {
	if inbound != nil {
		if inbound.ShareAddrStrategy == "custom" && strings.TrimSpace(inbound.ShareAddr) != "" {
			return stripHostPort(inbound.ShareAddr)
		}
		listen := strings.TrimSpace(inbound.Listen)
		if listen != "" && listen != "0.0.0.0" && listen != "::" && listen != "::0" {
			return stripHostPort(listen)
		}
	}
	var settingSvc SettingService
	if d, err := settingSvc.GetWebDomain(); err == nil && strings.TrimSpace(d) != "" {
		return stripHostPort(d)
	}
	if d, err := settingSvc.GetSubDomain(); err == nil && strings.TrimSpace(d) != "" {
		return stripHostPort(d)
	}
	return stripHostPort(fallbackHost)
}

func stripHostPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}
