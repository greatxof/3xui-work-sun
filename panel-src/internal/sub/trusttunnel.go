package sub

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"

	"gorm.io/gorm"
)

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
		return nil, nil, xray.ClientTraffic{}, nil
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
		certPEM := ""
		hostname := m.inst.Settings.Hostname
		if hostname == "" {
			hostname = remoteHost
		}
		if _, _, isSelfSigned, _ := trusttunnel.ResolveServerTLS(&m.inst.Settings, hostname, trusttunnel.DefaultACMEDir); isSelfSigned {
			certPEM = m.inst.Settings.ServerCert
		}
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
			if isTrustTunnelSubClientBlocked(db, c, nowMs) {
				return "", "", http.StatusForbidden, fmt.Errorf("profile expired or traffic depleted")
			}
			remoteHost := s.resolveOpenVPNProfileHost(ib, requestHost)
			certPEM := ""
			hostname := inst.Settings.Hostname
			if hostname == "" {
				hostname = remoteHost
			}
			if _, _, isSelfSigned, _ := trusttunnel.ResolveServerTLS(&inst.Settings, hostname, trusttunnel.DefaultACMEDir); isSelfSigned {
				certPEM = inst.Settings.ServerCert
			}
			tomlStr, err := trusttunnel.RenderClientTOML(inst, c, remoteHost, certPEM)
			if err != nil {
				return "", "", http.StatusBadRequest, err
			}
			return c.Email, tomlStr, http.StatusOK, nil
		}
	}
	return "", "", http.StatusNotFound, fmt.Errorf("profile not found")
}

func isTrustTunnelSubClientBlocked(db *gorm.DB, client trusttunnel.ClientSettings, nowMs int64) bool {
	if client.ExpiryTime > 0 && client.ExpiryTime <= nowMs {
		return true
	}
	if client.Email == "" {
		return false
	}
	var tr xray.ClientTraffic
	if err := db.Model(&xray.ClientTraffic{}).Where("email = ?", client.Email).Take(&tr).Error; err == nil {
		if !tr.Enable {
			return true
		}
		if tr.ExpiryTime > 0 && tr.ExpiryTime <= nowMs {
			return true
		}
		total := client.TotalGB
		if tr.Total > 0 {
			total = tr.Total
		}
		if total > 0 && (tr.Up+tr.Down) >= total {
			return true
		}
	}
	return false
}
