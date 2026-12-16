package job

import (
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/web/websocket"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

const defaultOpenVPNSpeedSampleInterval = 10 * time.Second

type OpenVPNJob struct {
	inboundService  service.InboundService
	runMu           sync.Mutex
	lastSpeedSample time.Time
}

func NewOpenVPNJob() *OpenVPNJob {
	return new(OpenVPNJob)
}

func (j *OpenVPNJob) Run() {
	j.runMu.Lock()
	defer j.runMu.Unlock()

	service.RLockCascadeReconcile()
	defer service.RUnlockCascadeReconcile()

	desired, err := j.inboundService.DesiredOpenVPNInstances()
	if err != nil {
		logger.Warning("openvpn job: get desired instances failed:", err)
		return
	}

	mgr := openvpn.GetManager()
	mgr.Reconcile(desired)

	inDeltas, clientDeltas, onlineEmails, activeTrafficTags := mgr.CollectAllTraffic()
	j.processCollectedTraffic(mgr, inDeltas, clientDeltas, onlineEmails, activeTrafficTags, time.Now())
}

func (j *OpenVPNJob) processCollectedTraffic(
	mgr *openvpn.Manager,
	inDeltas []openvpn.InboundTrafficDelta,
	clientDeltas []openvpn.ClientTrafficDelta,
	onlineEmails []string,
	activeTrafficTags []string,
	sampledAt time.Time,
) (map[string]any, bool) {
	inboundTraffics := make([]*xray.Traffic, 0, len(inDeltas))
	for _, d := range inDeltas {
		if d.Up == 0 && d.Down == 0 {
			continue
		}
		inboundTraffics = append(inboundTraffics, &xray.Traffic{
			IsInbound: true,
			InboundId: d.InboundID,
			Tag:       d.Tag,
			Up:        d.Up,
			Down:      d.Down,
		})
	}
	clientTraffics := make([]*xray.ClientTraffic, 0, len(clientDeltas))
	movedEmails := make([]string, 0, len(clientDeltas))
	for _, d := range clientDeltas {
		if d.Up == 0 && d.Down == 0 {
			continue
		}
		clientTraffics = append(clientTraffics, &xray.ClientTraffic{
			InboundId: d.InboundID,
			Email:     d.Email,
			Up:        d.Up,
			Down:      d.Down,
		})
		if d.Email != "" {
			movedEmails = append(movedEmails, d.Email)
		}
	}

	sampleInterval := openvpnSpeedSampleInterval(j.lastSpeedSample, sampledAt)
	persisted := true
	if len(inboundTraffics) > 0 || len(clientTraffics) > 0 {
		_, clientsDisabled, addErr := j.inboundService.AddTraffic(inboundTraffics, clientTraffics)
		if addErr != nil {
			logger.Warning("openvpn job: add traffic failed:", addErr)
			if mgr != nil {
				mgr.RequeueTraffic(inDeltas, clientDeltas)
			}
			persisted = false
		} else if clientsDisabled && mgr != nil {
			if refreshed, refErr := j.inboundService.DesiredOpenVPNInstances(); refErr == nil {
				mgr.Reconcile(refreshed)
			}
		}
	}

	if len(onlineEmails) > 0 {
		if err := j.inboundService.BumpClientsLastOnline(onlineEmails); err != nil {
			logger.Warning("openvpn job: bump last online failed:", err)
		}
	}

	// Only mark tags that actually have online sessions or moved bytes, never
	// all enabled OpenVPN tags when idle.
	j.inboundService.RefreshLocalOnlineClients(onlineEmails, activeTrafficTags)

	if !persisted {
		return nil, false
	}

	j.lastSpeedSample = sampledAt
	payload := openvpnSpeedPayload(inboundTraffics, clientTraffics, sampleInterval)
	websocket.BroadcastTraffic(payload)
	if (len(inboundTraffics) > 0 || len(clientTraffics) > 0) && websocket.HasClients() {
		broadcastExternalClientStats(&j.inboundService, movedEmails)
	}
	return payload, true
}

func openvpnSpeedSampleInterval(previous, current time.Time) time.Duration {
	if previous.IsZero() || !current.After(previous) {
		return defaultOpenVPNSpeedSampleInterval
	}
	return current.Sub(previous)
}

func openvpnSpeedPayload(inboundTraffics []*xray.Traffic, clientTraffics []*xray.ClientTraffic, sampleInterval time.Duration) map[string]any {
	return externalSpeedPayload("openvpn", inboundTraffics, clientTraffics, sampleInterval)
}

func externalSpeedPayload(source string, inboundTraffics []*xray.Traffic, clientTraffics []*xray.ClientTraffic, sampleInterval time.Duration) map[string]any {
	intervalMs := sampleInterval.Milliseconds()
	if intervalMs < 1 {
		intervalMs = 1
	}
	if inboundTraffics == nil {
		inboundTraffics = []*xray.Traffic{}
	}
	if clientTraffics == nil {
		clientTraffics = []*xray.ClientTraffic{}
	}
	return map[string]any{
		"traffics":                inboundTraffics,
		"trafficSource":           source,
		"trafficIntervalMs":       intervalMs,
		"clientTraffics":          clientTraffics,
		"clientTrafficSource":     source,
		"clientTrafficIntervalMs": intervalMs,
	}
}

func persistExternalTrafficBatch(
	source string,
	inboundService *service.InboundService,
	inboundTraffics []*xray.Traffic,
	clientTraffics []*xray.ClientTraffic,
	movedEmails []string,
	onlineEmails []string,
	activeTrafficTags []string,
	lastSpeedSample *time.Time,
	sampledAt time.Time,
	defaultInterval time.Duration,
	onAddFailed func(),
	onClientsDisabled func(),
) (map[string]any, bool) {
	sampleInterval := defaultInterval
	if !lastSpeedSample.IsZero() && sampledAt.After(*lastSpeedSample) {
		sampleInterval = sampledAt.Sub(*lastSpeedSample)
	}

	persisted := true
	if len(inboundTraffics) > 0 || len(clientTraffics) > 0 {
		_, clientsDisabled, addErr := inboundService.AddTraffic(inboundTraffics, clientTraffics)
		if addErr != nil {
			logger.Warning(source+" job: add traffic failed:", addErr)
			if onAddFailed != nil {
				onAddFailed()
			}
			persisted = false
		} else if clientsDisabled && onClientsDisabled != nil {
			onClientsDisabled()
		}
	}

	if len(onlineEmails) > 0 {
		if err := inboundService.BumpClientsLastOnline(onlineEmails); err != nil {
			logger.Warning(source+" job: bump last online failed:", err)
		}
	}

	inboundService.RefreshLocalOnlineClients(onlineEmails, activeTrafficTags)

	if !persisted {
		return nil, false
	}

	*lastSpeedSample = sampledAt
	payload := externalSpeedPayload(source, inboundTraffics, clientTraffics, sampleInterval)
	websocket.BroadcastTraffic(payload)
	if (len(inboundTraffics) > 0 || len(clientTraffics) > 0) && websocket.HasClients() {
		broadcastExternalClientStats(inboundService, movedEmails)
	}
	return payload, true
}

func broadcastExternalClientStats(inboundService *service.InboundService, movedEmails []string) {
	if inboundService == nil {
		return
	}
	payload := map[string]any{"snapshot": false}
	if len(movedEmails) > 0 {
		if stats, err := inboundService.GetActiveClientTraffics(movedEmails); err != nil {
			logger.Warning("external traffic job: get active client traffics failed:", err)
		} else if len(stats) > 0 {
			payload["clients"] = stats
		}
	}
	if summary, err := inboundService.GetInboundsTrafficSummary(); err != nil {
		logger.Warning("external traffic job: get inbounds traffic summary failed:", err)
	} else if len(summary) > 0 {
		payload["inbounds"] = summary
	}
	if len(payload) > 1 {
		websocket.BroadcastClientStats(payload)
	}
}
