package job

import (
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/trusttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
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

	service.RLockCascadeReconcile()
	defer service.RUnlockCascadeReconcile()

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

	var onAddFailed func()
	var onClientsDisabled func()
	if mgr != nil {
		onAddFailed = func() { mgr.RequeueTraffic(inDeltas, clientDeltas) }
		onClientsDisabled = func() {
			if refreshed, refErr := j.inboundService.DesiredTrustTunnelInstances(); refErr == nil {
				mgr.Reconcile(refreshed)
			}
		}
	}

	return persistExternalTrafficBatch(
		"trusttunnel",
		&j.inboundService,
		inboundTraffics,
		clientTraffics,
		movedEmails,
		onlineEmails,
		activeTrafficTags,
		&j.lastSpeedSample,
		sampledAt,
		defaultTrustTunnelSpeedSampleInterval,
		onAddFailed,
		onClientsDisabled,
	)
}
