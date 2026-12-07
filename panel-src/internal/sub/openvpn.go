package sub

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

type OpenVPNProfileItem struct {
	InboundID   int    `json:"inboundId"`
	Remark      string `json:"remark"`
	Email       string `json:"email"`
	Token       string `json:"token"`
	DownloadURL string `json:"downloadUrl"`
}

func (s *SubService) GetOpenVPNProfiles(subId, scheme, hostWithPort, subPath string) ([]OpenVPNProfileItem, []string, xray.ClientTraffic, error) {
	if strings.TrimSpace(subId) == "" {
		return nil, nil, xray.ClientTraffic{}, nil
	}
	db := database.GetDB()
	var inbounds []*model.Inbound
	if err := db.Model(&model.Inbound{}).
		Where("protocol = ? AND enable = ? AND node_id IS NULL", model.OpenVPN, true).
		Order("sub_sort_index ASC").
		Order("id ASC").
		Find(&inbounds).Error; err != nil {
		return nil, nil, xray.ClientTraffic{}, err
	}

	type matchEntry struct {
		inbound *model.Inbound
		client  openvpn.ClientSettings
	}
	var matches []matchEntry
	var emails []string
	var hasEnabled bool

	for _, ib := range inbounds {
		if ib.ExcludeFromSub {
			continue
		}
		inst, ok := openvpn.InstanceFromInbound(ib)
		if !ok {
			continue
		}
		for _, c := range inst.Settings.Clients {
			if c.SubID != subId {
				continue
			}
			matches = append(matches, matchEntry{inbound: ib, client: c})
			if c.Email != "" {
				emails = append(emails, c.Email)
			}
			if c.Enable {
				hasEnabled = true
			}
		}
	}

	if len(matches) == 0 {
		return nil, nil, xray.ClientTraffic{}, nil
	}

	baseURL := s.resolveOpenVPNDownloadBase(scheme, hostWithPort, subPath)
	out := make([]OpenVPNProfileItem, 0, len(matches))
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
			remark = "OpenVPN (Error-Free)"
		}
		out = append(out, OpenVPNProfileItem{
			InboundID:   m.inbound.Id,
			Remark:      remark,
			Email:       m.client.Email,
			Token:       token,
			DownloadURL: baseURL + "ovpn/" + token + ".ovpn",
		})
	}

	traffic, _ := s.AggregateTrafficByEmails(emails)
	traffic.Enable = hasEnabled
	return out, emails, traffic, nil
}

func (s *SubService) resolveOpenVPNDownloadBase(scheme, hostWithPort, subPath string) string {
	configuredSubURI, _ := s.settingService.GetSubURI()
	base := ""
	if strings.TrimSpace(configuredSubURI) != "" {
		base = strings.TrimRight(configuredSubURI, "/") + "/"
		return base
	}
	if scheme == "" {
		scheme = "https"
	}
	if hostWithPort == "" {
		hostWithPort = s.configuredPublicHost()
	}
	path := subPath
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return fmt.Sprintf("%s://%s%s", scheme, hostWithPort, path)
}

func (s *SubService) ResolveOpenVPNProfile(token, requestHost string) (string, string, int, error) {
	return s.ResolveOpenVPNProfileWithOptions(token, requestHost, openvpn.ClientProfileOptions{})
}

func (s *SubService) ResolveOpenVPNProfileWithOptions(token, requestHost string, opts openvpn.ClientProfileOptions) (string, string, int, error) {
	subId, targetInboundID := splitOpenVPNToken(token)
	if subId == "" {
		return "", "", http.StatusNotFound, fmt.Errorf("missing token")
	}

	db := database.GetDB()
	var inbounds []*model.Inbound
	q := db.Model(&model.Inbound{}).Where("protocol = ? AND node_id IS NULL", model.OpenVPN).Order("id ASC")
	if targetInboundID > 0 {
		q = q.Where("id = ?", targetInboundID)
	}
	if err := q.Find(&inbounds).Error; err != nil {
		return "", "", http.StatusInternalServerError, err
	}

	nowMs := time.Now().UnixMilli()
	for _, ib := range inbounds {
		inst, ok := openvpn.InstanceFromInbound(ib)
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
			if isOpenVPNSubClientBlocked(db, c, nowMs) {
				return "", "", http.StatusForbidden, fmt.Errorf("profile expired or traffic depleted")
			}
			remoteHost := s.resolveOpenVPNProfileHost(ib, requestHost)
			profile, err := openvpn.RenderClientProfileWithOptions(inst, c, remoteHost, opts)
			if err != nil {
				return "", "", http.StatusBadRequest, err
			}
			return c.Email, profile, http.StatusOK, nil
		}
	}
	return "", "", http.StatusNotFound, fmt.Errorf("profile not found")
}

func splitOpenVPNToken(token string) (subId string, inboundID int) {
	clean := strings.TrimSpace(token)
	if clean == "" {
		return "", 0
	}
	if idx := strings.LastIndex(clean, "-"); idx > 0 {
		if id, err := strconv.Atoi(clean[idx+1:]); err == nil && id > 0 {
			return clean[:idx], id
		}
	}
	return clean, 0
}

func isOpenVPNSubClientBlocked(db *gorm.DB, client openvpn.ClientSettings, nowMs int64) bool {
	return isExternalSubClientBlocked(db, client.Email, client.TotalGB, client.ExpiryTime, nowMs)
}

func isExternalSubClientBlocked(db *gorm.DB, email string, totalGB, expiryTime, nowMs int64) bool {
	if expiryTime > 0 && expiryTime <= nowMs {
		return true
	}
	if email == "" {
		return false
	}
	var tr xray.ClientTraffic
	if err := db.Model(&xray.ClientTraffic{}).Where("email = ?", email).Take(&tr).Error; err == nil {
		if !tr.Enable {
			return true
		}
		if tr.ExpiryTime > 0 && tr.ExpiryTime <= nowMs {
			return true
		}
		total := totalGB
		if tr.Total > 0 {
			total = tr.Total
		}
		if total > 0 && (tr.Up+tr.Down) >= total {
			return true
		}
	}
	return false
}

func (s *SubService) resolveOpenVPNProfileHost(inbound *model.Inbound, fallbackHost string) string {
	if inbound != nil {
		if inbound.ShareAddrStrategy == "custom" && strings.TrimSpace(inbound.ShareAddr) != "" {
			return stripHostPort(inbound.ShareAddr)
		}
		listen := strings.TrimSpace(inbound.Listen)
		if listen != "" && listen != "0.0.0.0" && listen != "::" && listen != "::0" {
			return stripHostPort(listen)
		}
	}
	if webDomain, err := s.settingService.GetWebDomain(); err == nil && strings.TrimSpace(webDomain) != "" {
		return stripHostPort(webDomain)
	}
	if subDomain, err := s.settingService.GetSubDomain(); err == nil && strings.TrimSpace(subDomain) != "" {
		return stripHostPort(subDomain)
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
