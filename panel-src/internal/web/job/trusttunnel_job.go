package job

import (
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/web/websocket"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

const defaultTrustTunnelSpeedSampleInterval = 10 * time.Second

type TrustTunnelJob struct {
	inboundService  service.InboundService
	runMu           sync.Mutex
	lastSpeedSample time.Time
}

func NewTrustTunnelJob() *TrustTunnelJob {
	return new(TrustTunnelJob)
}

func (j *TrustTunnelJob) Run() {
	j.runMu.Lock()
	defer j.runMu.Unlock()

	desired, err := j.inboundService.DesiredTrustTunnelInstances()
	if err != nil {
		logger.Warning("trusttunnel job: get desired instances failed:", err)
		return
	}

	mgr := trusttunnel.GetManager()
	mgr.Reconcile(desired)

	inDeltas, clientDeltas, onlineEmails, activeTrafficTags := mgr.CollectAllTraffic()
	j.processCollectedTraffic(mgr, inDeltas, clientDeltas, onlineEmails, activeTrafficTags, time.Now())
}

func (j *TrustTunnelJob) processCollectedTraffic(
	mgr *trusttunnel.Manager,
	inDeltas []trusttunnel.InboundTrafficDelta,
	clientDeltas []trusttunnel.ClientTrafficDelta,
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

	sampleInterval := trustTunnelSpeedSampleInterval(j.lastSpeedSample, sampledAt)
	persisted := true
	if len(inboundTraffics) > 0 || len(clientTraffics) > 0 {
		_, clientsDisabled, addErr := j.inboundService.AddTraffic(inboundTraffics, clientTraffics)
		if addErr != nil {
			logger.Warning("trusttunnel job: add traffic failed:", addErr)
			if mgr != nil {
				mgr.RequeueTraffic(inDeltas, clientDeltas)
			}
			persisted = false
		} else if clientsDisabled && mgr != nil {
			if refreshed, refErr := j.inboundService.DesiredTrustTunnelInstances(); refErr == nil {
				mgr.Reconcile(refreshed)
			}
		}
	}

	if len(onlineEmails) > 0 {
		if err := j.inboundService.BumpClientsLastOnline(onlineEmails); err != nil {
			logger.Warning("trusttunnel job: bump last online failed:", err)
		}
	}

	j.inboundService.RefreshLocalOnlineClients(onlineEmails, activeTrafficTags)

	if !persisted {
		return nil, false
	}

	j.lastSpeedSample = sampledAt
	payload := trustTunnelSpeedPayload(inboundTraffics, clientTraffics, sampleInterval)
	websocket.BroadcastTraffic(payload)
	if (len(inboundTraffics) > 0 || len(clientTraffics) > 0) && websocket.HasClients() {
		broadcastExternalClientStats(&j.inboundService, movedEmails)
	}
	return payload, true
}

func trustTunnelSpeedSampleInterval(previous, current time.Time) time.Duration {
	if previous.IsZero() || !current.After(previous) {
		return defaultTrustTunnelSpeedSampleInterval
	}
	return current.Sub(previous)
}

func trustTunnelSpeedPayload(inboundTraffics []*xray.Traffic, clientTraffics []*xray.ClientTraffic, sampleInterval time.Duration) map[string]any {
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
		"trafficSource":           "trusttunnel",
		"trafficIntervalMs":       intervalMs,
		"clientTraffics":          clientTraffics,
		"clientTrafficSource":     "trusttunnel",
		"clientTrafficIntervalMs": intervalMs,
	}
}
