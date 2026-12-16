package sub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
	"gorm.io/gorm"
)

const cascadeTrustTunnelProfilesKey = "cascadeTrustTunnelProfiles"

type cascadeTrustTunnelPayload struct {
	Enabled  bool                        `json:"enabled"`
	Profiles []cascadeTrustTunnelProfile `json:"profiles"`
}

type cascadeTrustTunnelProfile struct {
	Tag      string `json:"tag"`
	Remark   string `json:"remark"`
	Email    string `json:"email"`
	DeepLink string `json:"deepLink"`
	TOML     string `json:"toml"`
}

type TrustTunnelProfileItem struct {
	InboundID   int    `json:"inboundId"`
	Remark      string `json:"remark"`
	Email       string `json:"email"`
	Token       string `json:"token"`
	DeepLink    string `json:"deepLink"`
	DownloadURL string `json:"downloadUrl"`
}

func (s *SubService) GetTrustTunnelProfiles(subId, scheme, hostWithPort, subPath string) ([]TrustTunnelProfileItem, []string, xray.ClientTraffic, error) {
	if strings.TrimSpace(subId) == "" {
		return nil, nil, xray.ClientTraffic{}, nil
	}
	db := database.GetDB()
	var inbounds []*model.Inbound
	if err := db.Model(&model.Inbound{}).
		Where("protocol = ? AND enable = ? AND node_id IS NULL", model.TrustTunnel, true).
		Order("sub_sort_index ASC").
		Order("id ASC").
		Find(&inbounds).Error; err != nil {
		return nil, nil, xray.ClientTraffic{}, err
	}

	type matchEntry struct {
		inbound *model.Inbound
		inst    trusttunnel.Instance
		client  trusttunnel.ClientSettings
	}
	var matches []matchEntry
	var emails []string
	var hasEnabled bool

	for _, ib := range inbounds {
		if ib.ExcludeFromSub {
			continue
		}
		inst, ok := trusttunnel.InstanceFromInbound(ib)
		if !ok {
			continue
		}
		for _, c := range inst.Settings.Clients {
			if c.SubID != subId {
				continue
			}
			matches = append(matches, matchEntry{inbound: ib, inst: inst, client: c})
			if c.Email != "" {
				emails = append(emails, c.Email)
			}
			if c.Enable {
				hasEnabled = true
			}
		}
	}

	if len(matches) == 0 {
		return s.getCascadeTrustTunnelProfiles(db, subId, scheme, hostWithPort, subPath)
	}

	baseURL := s.resolveOpenVPNDownloadBase(scheme, hostWithPort, subPath)
	out := make([]TrustTunnelProfileItem, 0, len(matches))
	multi := len(matches) > 1
	for _, m := range matches {
		token := subId
		if multi {
			token = fmt.Sprintf("%s-%d", subId, m.inbound.Id)
		}
		remark := strings.TrimSpace(m.inbound.Remark)
		if remark == "" {
			remark = m.inbound.Tag
		}
		if remark == "" {
			remark = "TrustTunnel"
		}
		remoteHost := s.resolveOpenVPNProfileHost(m.inbound, hostWithPort)
		hostname := m.inst.Settings.Hostname
		if hostname == "" {
			hostname = remoteHost
		}
		certPEM := trusttunnel.ResolveClientEmbedCertPEM(
			&m.inst.Settings,
			hostname,
			trusttunnel.DefaultACMEDir,
			m.inst.Settings.CustomSNI,
			m.inbound.ShareAddr,
			m.client.CustomSNI,
		)
		deepLink, _ := trusttunnel.BuildClientDeepLink(m.inst, m.client, remoteHost, certPEM)
		out = append(out, TrustTunnelProfileItem{
			InboundID:   m.inbound.Id,
			Remark:      remark,
			Email:       m.client.Email,
			Token:       token,
			DeepLink:    deepLink,
			DownloadURL: baseURL + "trusttunnel/" + token + ".toml",
		})
	}

	traffic, _ := s.AggregateTrafficByEmails(emails)
	traffic.Enable = hasEnabled
	return out, emails, traffic, nil
}

func (s *SubService) ResolveTrustTunnelProfile(token, requestHost string) (string, string, int, error) {
	if subId, cascadeIdx, ok := splitCascadeTrustTunnelToken(token); ok {
		return s.resolveCascadeTrustTunnelProfile(subId, cascadeIdx)
	}
	subId, targetInboundID := splitOpenVPNToken(token)
	if subId == "" {
		return "", "", http.StatusNotFound, fmt.Errorf("missing token")
	}

	db := database.GetDB()
	var inbounds []*model.Inbound
	q := db.Model(&model.Inbound{}).Where("protocol = ? AND node_id IS NULL", model.TrustTunnel).Order("id ASC")
	if targetInboundID > 0 {
		q = q.Where("id = ?", targetInboundID)
	}
	if err := q.Find(&inbounds).Error; err != nil {
		return "", "", http.StatusInternalServerError, err
	}

	nowMs := time.Now().UnixMilli()
	for _, ib := range inbounds {
		inst, ok := trusttunnel.InstanceFromInbound(ib)
		if !ok {
			continue
		}
		for _, c := range inst.Settings.Clients {
			if c.SubID != subId {
				continue
			}
			if !ib.Enable || !c.Enable {
				return "", "", http.StatusForbidden, fmt.Errorf("profile is disabled")
			}
			if isExternalSubClientBlocked(db, c.Email, c.TotalGB, c.ExpiryTime, nowMs) {
				return "", "", http.StatusForbidden, fmt.Errorf("profile expired or traffic depleted")
			}
			remoteHost := s.resolveOpenVPNProfileHost(ib, requestHost)
			hostname := inst.Settings.Hostname
			if hostname == "" {
				hostname = remoteHost
			}
			certPEM := trusttunnel.ResolveClientEmbedCertPEM(
				&inst.Settings,
				hostname,
				trusttunnel.DefaultACMEDir,
				inst.Settings.CustomSNI,
				ib.ShareAddr,
				c.CustomSNI,
			)
			tomlStr, err := trusttunnel.RenderClientTOML(inst, c, remoteHost, certPEM)
			if err != nil {
				return "", "", http.StatusBadRequest, err
			}
			return c.Email, tomlStr, http.StatusOK, nil
		}
	}
	return "", "", http.StatusNotFound, fmt.Errorf("profile not found")
}

func loadCascadeTrustTunnelPayload(db *gorm.DB) (cascadeTrustTunnelPayload, bool) {
	var setting model.Setting
	if err := db.Model(&model.Setting{}).Where("key = ?", cascadeTrustTunnelProfilesKey).First(&setting).Error; err != nil {
		return cascadeTrustTunnelPayload{}, false
	}
	raw := strings.TrimSpace(setting.Value)
	if raw == "" {
		return cascadeTrustTunnelPayload{}, false
	}
	var payload cascadeTrustTunnelPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return cascadeTrustTunnelPayload{}, false
	}
	if !payload.Enabled || len(payload.Profiles) == 0 {
		return cascadeTrustTunnelPayload{}, false
	}
	return payload, true
}

func splitCascadeTrustTunnelToken(token string) (string, int, bool) {
	clean := strings.TrimSpace(token)
	const marker = "-cascade-"
	idx := strings.LastIndex(clean, marker)
	if idx <= 0 {
		return "", 0, false
	}
	subId := clean[:idx]
	numStr := clean[idx+len(marker):]
	n, err := strconv.Atoi(numStr)
	if err != nil || n <= 0 {
		return "", 0, false
	}
	return subId, n, true
}

func hasActiveLocalSubID(db *gorm.DB, subId string) (found bool, active bool) {
	if strings.TrimSpace(subId) == "" {
		return false, false
	}
	var inbounds []*model.Inbound
	if err := db.Model(&model.Inbound{}).
		Where("node_id IS NULL").
		Find(&inbounds).Error; err != nil {
		return false, false
	}
	nowMs := time.Now().UnixMilli()
	for _, ib := range inbounds {
		if ib.Protocol == model.TrustTunnel {
			continue
		}
		var parsed struct {
			Clients []struct {
				Email      string `json:"email"`
				Enable     bool   `json:"enable"`
				SubID      string `json:"subId"`
				TotalGB    int64  `json:"totalGB"`
				ExpiryTime int64  `json:"expiryTime"`
			} `json:"clients"`
		}
		if err := json.Unmarshal([]byte(ib.Settings), &parsed); err != nil {
			continue
		}
		for _, c := range parsed.Clients {
			if c.SubID != subId {
				continue
			}
			found = true
			if !ib.Enable || !c.Enable {
				continue
			}
			if isExternalSubClientBlocked(db, c.Email, c.TotalGB, c.ExpiryTime, nowMs) {
				continue
			}
			return true, true
		}
	}
	return found, false
}

func (s *SubService) getCascadeTrustTunnelProfiles(db *gorm.DB, subId, scheme, hostWithPort, subPath string) ([]TrustTunnelProfileItem, []string, xray.ClientTraffic, error) {
	payload, ok := loadCascadeTrustTunnelPayload(db)
	if !ok {
		return nil, nil, xray.ClientTraffic{}, nil
	}
	_, active := hasActiveLocalSubID(db, subId)
	if !active {
		return nil, nil, xray.ClientTraffic{}, nil
	}
	baseURL := s.resolveOpenVPNDownloadBase(scheme, hostWithPort, subPath)
	out := make([]TrustTunnelProfileItem, 0, len(payload.Profiles))
	for i, p := range payload.Profiles {
		if strings.TrimSpace(p.DeepLink) == "" || strings.TrimSpace(p.TOML) == "" {
			continue
		}
		token := fmt.Sprintf("%s-cascade-%d", subId, i+1)
		remark := strings.TrimSpace(p.Remark)
		if remark == "" {
			remark = strings.TrimSpace(p.Tag)
		}
		if remark == "" {
			remark = "TrustTunnel"
		}
		out = append(out, TrustTunnelProfileItem{
			InboundID:   -(i + 1),
			Remark:      remark,
			Email:       p.Email,
			Token:       token,
			DeepLink:    p.DeepLink,
			DownloadURL: baseURL + "trusttunnel/" + token + ".toml",
		})
	}
	return out, nil, xray.ClientTraffic{}, nil
}

func (s *SubService) resolveCascadeTrustTunnelProfile(subId string, cascadeIdx int) (string, string, int, error) {
	db := database.GetDB()
	payload, ok := loadCascadeTrustTunnelPayload(db)
	if !ok {
		return "", "", http.StatusNotFound, fmt.Errorf("cascade profiles disabled")
	}
	found, active := hasActiveLocalSubID(db, subId)
	if !found {
		return "", "", http.StatusNotFound, fmt.Errorf("profile not found")
	}
	if !active {
		return "", "", http.StatusForbidden, fmt.Errorf("profile is disabled or expired")
	}
	if cascadeIdx < 1 || cascadeIdx > len(payload.Profiles) {
		return "", "", http.StatusNotFound, fmt.Errorf("cascade profile index out of range")
	}
	p := payload.Profiles[cascadeIdx-1]
	email := strings.TrimSpace(p.Email)
	if email == "" {
		email = "cascade-trusttunnel"
	}
	return email, p.TOML, http.StatusOK, nil
}
