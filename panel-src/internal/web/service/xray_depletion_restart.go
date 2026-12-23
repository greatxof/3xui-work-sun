package service

import (
	"sync/atomic"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

// pendingXraySessionDrop asks the next tick to replace the core: the API removed a client's
// credential, and only a new process ends the sessions that client still has open.
var pendingXraySessionDrop atomic.Bool

func removalLeavesXraySessions(inbound *model.Inbound) bool {
	if !inbound.Enable {
		return false
	}
	switch inbound.Protocol {
	case model.MTProto, model.AmneziaWG, model.TUIC, model.WireGuard, model.OpenVPN, model.TrustTunnel:
		return false
	default:
		return true
	}
}
