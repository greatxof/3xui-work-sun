package job

import (
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v3/internal/amneziawgkern"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpn"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestOpenVPNAndAmneziaWGInboundTrafficIsolationWithSharedEmail(t *testing.T) {
	setupIntegrationDB(t)
	db := database.GetDB()

	awgInbound := &model.Inbound{
		UserId:   1,
		Tag:      "awg-51820-udp",
		Enable:   true,
		Port:     51820,
		Protocol: model.AmneziaWG,
		Settings: `{"clients":[{"email":"starter","enable":true}]}`,
	}
	if err := db.Create(awgInbound).Error; err != nil {
		t.Fatalf("create amneziawg inbound: %v", err)
	}

	ovpnInbound := &model.Inbound{
		UserId:   1,
		Tag:      "ovpn-41194-udp",
		Enable:   true,
		Port:     41194,
		Protocol: model.OpenVPN,
		Settings: `{"clients":[{"email":"starter","enable":true}]}`,
	}
	if err := db.Create(ovpnInbound).Error; err != nil {
		t.Fatalf("create openvpn inbound: %v", err)
	}

	// Shared client email "starter" whose legacy client_traffics.inbound_id points to AWG.
	if err := db.Create(&xray.ClientTraffic{
		InboundId: awgInbound.Id,
		Email:     "starter",
		Enable:    true,
	}).Error; err != nil {
		t.Fatalf("create shared client traffic: %v", err)
	}

	// 1) Process real OpenVPN traffic for "starter".
	ovpnJob := NewOpenVPNJob()
	t0 := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	ovpnPayload, ok := ovpnJob.processCollectedTraffic(
		nil,
		[]openvpn.InboundTrafficDelta{{InboundID: ovpnInbound.Id, Tag: ovpnInbound.Tag, Up: 1000, Down: 2000}},
		[]openvpn.ClientTrafficDelta{{InboundID: ovpnInbound.Id, Email: "starter", Up: 1000, Down: 2000}},
		[]string{"starter"},
		[]string{ovpnInbound.Tag},
		t0,
	)
	if !ok {
		t.Fatal("expected OpenVPN traffic processing to persist")
	}

	var gotAWG, gotOVPN model.Inbound
	if err := db.First(&gotAWG, awgInbound.Id).Error; err != nil {
		t.Fatalf("reload awg inbound: %v", err)
	}
	if err := db.First(&gotOVPN, ovpnInbound.Id).Error; err != nil {
		t.Fatalf("reload ovpn inbound: %v", err)
	}
	if gotOVPN.Up != 1000 || gotOVPN.Down != 2000 {
		t.Fatalf("openvpn inbound traffic = (%d, %d), want (1000, 2000)", gotOVPN.Up, gotOVPN.Down)
	}
	if gotAWG.Up != 0 || gotAWG.Down != 0 {
		t.Fatalf("amneziawg inbound must not receive openvpn traffic: got (%d, %d), want (0, 0)", gotAWG.Up, gotAWG.Down)
	}

	var gotClient xray.ClientTraffic
	if err := db.Where("email = ?", "starter").First(&gotClient).Error; err != nil {
		t.Fatalf("reload client traffic: %v", err)
	}
	if gotClient.Up != 1000 || gotClient.Down != 2000 {
		t.Fatalf("client traffic after openvpn = (%d, %d), want (1000, 2000)", gotClient.Up, gotClient.Down)
	}

	// Verify OpenVPN live speed WebSocket payload carries both inbound and client deltas.
	if ovpnPayload["trafficSource"] != "openvpn" || ovpnPayload["clientTrafficSource"] != "openvpn" {
		t.Fatalf("unexpected openvpn speed sources: %+v", ovpnPayload)
	}
	if ovpnPayload["trafficIntervalMs"] != int64(10000) || ovpnPayload["clientTrafficIntervalMs"] != int64(10000) {
		t.Fatalf("unexpected openvpn speed intervals: %+v", ovpnPayload)
	}
	ovpnInTr, _ := ovpnPayload["traffics"].([]*xray.Traffic)
	if len(ovpnInTr) != 1 || ovpnInTr[0].Tag != ovpnInbound.Tag || ovpnInTr[0].Up != 1000 || ovpnInTr[0].Down != 2000 {
		t.Fatalf("unexpected openvpn inbound speed payload: %+v", ovpnInTr)
	}
	ovpnClTr, _ := ovpnPayload["clientTraffics"].([]*xray.ClientTraffic)
	if len(ovpnClTr) != 1 || ovpnClTr[0].Email != "starter" || ovpnClTr[0].Up != 1000 || ovpnClTr[0].Down != 2000 {
		t.Fatalf("unexpected openvpn client speed payload: %+v", ovpnClTr)
	}

	// 2) Process real kernel-mode AmneziaWG traffic for "starter".
	const (
		awgIface = "xui-awg10"
		peerPub  = "starter-awg-pub"
	)
	kernelDesired := []amneziawgkern.Desired{{
		Instance: amneziawg.Instance{
			Id:    awgInbound.Id,
			Tag:   awgInbound.Tag,
			Peers: []amneziawg.Peer{{Email: "starter", PublicKey: peerPub}},
		},
	}}
	awgMgr := &kernelTrafficTestManager{
		id:    awgInbound.Id,
		state: amneziawgkern.TrafficInterfaceState{Name: awgIface, Generation: 1},
	}
	collector := amneziawgkern.NewCollector()
	t1 := t0.Add(10 * time.Second)
	awgInTr, awgClTr, movedEmails, hasManaged, persisted := collectKernelTrafficSample(
		&service.InboundService{},
		kernelDesired,
		awgMgr,
		collector,
		func(string) ([]amneziawgkern.PeerStat, error) {
			return []amneziawgkern.PeerStat{{
				PublicKey:       peerPub,
				LatestHandshake: t1.Unix(),
				RxBytes:         3000,
				TxBytes:         4000,
			}}, nil
		},
		t1,
	)
	if !hasManaged || !persisted {
		t.Fatalf("expected kernel amneziawg traffic sample to persist: hasManaged=%v persisted=%v", hasManaged, persisted)
	}
	if len(movedEmails) != 1 || movedEmails[0] != "starter" {
		t.Fatalf("unexpected moved emails: %v", movedEmails)
	}

	if err := db.First(&gotAWG, awgInbound.Id).Error; err != nil {
		t.Fatalf("reload awg inbound after awg traffic: %v", err)
	}
	if err := db.First(&gotOVPN, ovpnInbound.Id).Error; err != nil {
		t.Fatalf("reload ovpn inbound after awg traffic: %v", err)
	}
	if gotAWG.Up != 3000 || gotAWG.Down != 4000 {
		t.Fatalf("amneziawg inbound traffic = (%d, %d), want (3000, 4000)", gotAWG.Up, gotAWG.Down)
	}
	if gotOVPN.Up != 1000 || gotOVPN.Down != 2000 {
		t.Fatalf("openvpn inbound must remain isolated after awg traffic: got (%d, %d), want (1000, 2000)", gotOVPN.Up, gotOVPN.Down)
	}

	if err := db.Where("email = ?", "starter").First(&gotClient).Error; err != nil {
		t.Fatalf("reload client traffic after awg: %v", err)
	}
	if gotClient.Up != 4000 || gotClient.Down != 6000 {
		t.Fatalf("shared client total traffic = (%d, %d), want (4000, 6000)", gotClient.Up, gotClient.Down)
	}

	awgPayload := amneziawgSpeedPayload(awgInTr, awgClTr, 10*time.Second)
	if awgPayload["trafficSource"] != "amneziawg" || awgPayload["clientTrafficSource"] != "amneziawg" {
		t.Fatalf("unexpected amneziawg speed sources: %+v", awgPayload)
	}
	if len(awgInTr) != 1 || awgInTr[0].Tag != awgInbound.Tag || awgInTr[0].Up != 3000 || awgInTr[0].Down != 4000 {
		t.Fatalf("unexpected amneziawg inbound speed delta: %+v", awgInTr)
	}
	if len(awgClTr) != 1 || awgClTr[0].Email != "starter" || awgClTr[0].Up != 3000 || awgClTr[0].Down != 4000 {
		t.Fatalf("unexpected amneziawg client speed delta: %+v", awgClTr)
	}
}

func TestOpenVPNAndAmneziaWGSpeedSampleIntervals(t *testing.T) {
	now := time.Date(2026, time.December, 4, 12, 0, 10, 0, time.UTC)
	prev := now.Add(-12 * time.Second)

	if got := openvpnSpeedSampleInterval(time.Time{}, now); got != defaultOpenVPNSpeedSampleInterval {
		t.Fatalf("initial openvpn interval = %s, want %s", got, defaultOpenVPNSpeedSampleInterval)
	}
	if got := openvpnSpeedSampleInterval(prev, now); got != 12*time.Second {
		t.Fatalf("elapsed openvpn interval = %s, want 12s", got)
	}
	if got := amneziawgSpeedSampleInterval(time.Time{}, now); got != defaultAmneziaWGSpeedSampleInterval {
		t.Fatalf("initial amneziawg interval = %s, want %s", got, defaultAmneziaWGSpeedSampleInterval)
	}
	if got := amneziawgSpeedSampleInterval(prev, now); got != 12*time.Second {
		t.Fatalf("elapsed amneziawg interval = %s, want 12s", got)
	}
}

func TestOpenVPNIPv6UDPAndTCPTrafficAndLiveSpeedIsolation(t *testing.T) {
	setupIntegrationDB(t)
	db := database.GetDB()

	ovpnUDP := &model.Inbound{
		UserId:   1,
		Tag:      "OPENVPN-UDP-IPV6",
		Enable:   true,
		Listen:   "2001:db8::10",
		Port:     21194,
		Protocol: model.OpenVPN,
		Settings: `{"proto":"udp6","subnet":"10.8.11.0/24","subnetIpv6":"fd00:10:8:11::/64","clients":[{"email":"starter-openvpn-udp-v6","enable":true}]}`,
	}
	ovpnTCP := &model.Inbound{
		UserId:   1,
		Tag:      "OPENVPN-TCP-IPV6",
		Enable:   true,
		Listen:   "2001:db8::10",
		Port:     21195,
		Protocol: model.OpenVPN,
		Settings: `{"proto":"tcp6-server","subnet":"10.8.12.0/24","subnetIpv6":"fd00:10:8:12::/64","clients":[{"email":"starter-openvpn-tcp-v6","enable":true}]}`,
	}
	for _, ib := range []*model.Inbound{ovpnUDP, ovpnTCP} {
		if err := db.Create(ib).Error; err != nil {
			t.Fatalf("create %s: %v", ib.Tag, err)
		}
	}
	for _, ct := range []*xray.ClientTraffic{
		{InboundId: ovpnUDP.Id, Email: "starter-openvpn-udp-v6", Enable: true},
		{InboundId: ovpnTCP.Id, Email: "starter-openvpn-tcp-v6", Enable: true},
	} {
		if err := db.Create(ct).Error; err != nil {
			t.Fatalf("create client traffic %s: %v", ct.Email, err)
		}
	}

	ovpnJob := NewOpenVPNJob()
	t0 := time.Date(2026, time.December, 5, 12, 0, 0, 0, time.UTC)
	payload, ok := ovpnJob.processCollectedTraffic(
		nil,
		[]openvpn.InboundTrafficDelta{
			{InboundID: ovpnUDP.Id, Tag: ovpnUDP.Tag, Up: 1100, Down: 2200},
			{InboundID: ovpnTCP.Id, Tag: ovpnTCP.Tag, Up: 3300, Down: 4400},
		},
		[]openvpn.ClientTrafficDelta{
			{InboundID: ovpnUDP.Id, Email: "starter-openvpn-udp-v6", Up: 1100, Down: 2200},
			{InboundID: ovpnTCP.Id, Email: "starter-openvpn-tcp-v6", Up: 3300, Down: 4400},
		},
		[]string{"starter-openvpn-udp-v6", "starter-openvpn-tcp-v6"},
		[]string{ovpnUDP.Tag, ovpnTCP.Tag},
		t0,
	)
	if !ok {
		t.Fatal("expected IPv6 OpenVPN traffic processing to persist")
	}

	var gotUDP, gotTCP model.Inbound
	if err := db.First(&gotUDP, ovpnUDP.Id).Error; err != nil {
		t.Fatalf("reload udp inbound: %v", err)
	}
	if err := db.First(&gotTCP, ovpnTCP.Id).Error; err != nil {
		t.Fatalf("reload tcp inbound: %v", err)
	}
	if gotUDP.Up != 1100 || gotUDP.Down != 2200 {
		t.Fatalf("OPENVPN-UDP-IPV6 traffic = (%d, %d), want (1100, 2200)", gotUDP.Up, gotUDP.Down)
	}
	if gotTCP.Up != 3300 || gotTCP.Down != 4400 {
		t.Fatalf("OPENVPN-TCP-IPV6 traffic = (%d, %d), want (3300, 4400)", gotTCP.Up, gotTCP.Down)
	}
	inTr, _ := payload["traffics"].([]*xray.Traffic)
	if len(inTr) != 2 {
		t.Fatalf("expected 2 live speed inbound deltas, got %d", len(inTr))
	}
}
