package job

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

type OpenVPNJob struct {
	inboundService service.InboundService
	runMu          sync.Mutex
}

func NewOpenVPNJob() *OpenVPNJob {
	return new(OpenVPNJob)
}

func (j *OpenVPNJob) Run() {
	j.runMu.Lock()
	defer j.runMu.Unlock()

	desired, err := j.inboundService.DesiredOpenVPNInstances()
	if err != nil {
		logger.Warning("openvpn job: get desired instances failed:", err)
		return
	}

	activeTags := make([]string, 0, len(desired))
	for _, inst := range desired {
		activeTags = append(activeTags, inst.Tag)
	}

	mgr := openvpn.GetManager()
	mgr.Reconcile(desired)

	inDeltas, clientDeltas, onlineEmails, activeTrafficTags := mgr.CollectAllTraffic()
	inboundTraffics := make([]*xray.Traffic, 0, len(inDeltas))
	for _, d := range inDeltas {
		inboundTraffics = append(inboundTraffics, &xray.Traffic{
			IsInbound: true,
			Tag:       d.Tag,
			Up:        d.Up,
			Down:      d.Down,
		})
	}
	clientTraffics := make([]*xray.ClientTraffic, 0, len(clientDeltas))
	for _, d := range clientDeltas {
		clientTraffics = append(clientTraffics, &xray.ClientTraffic{
			Email: d.Email,
			Up:    d.Up,
			Down:  d.Down,
		})
	}

	if len(inboundTraffics) > 0 || len(clientTraffics) > 0 {
		_, clientsDisabled, addErr := j.inboundService.AddTraffic(inboundTraffics, clientTraffics)
		if addErr != nil {
			logger.Warning("openvpn job: add traffic failed:", addErr)
			mgr.RequeueTraffic(inDeltas, clientDeltas)
		} else if clientsDisabled {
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

	if len(activeTrafficTags) > 0 {
		j.inboundService.RefreshLocalOnlineClients(onlineEmails, activeTrafficTags)
	} else {
		j.inboundService.RefreshLocalOnlineClients(onlineEmails, activeTags)
	}
}
