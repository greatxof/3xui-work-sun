package openvpn

import (
	"testing"
)

func TestParseStatus2AndTrafficDeltas(t *testing.T) {
	statusSample := `TITLE,OpenVPN 2.6.14 x86_64-pc-linux-gnu
TIME,2026-11-30 12:00:00,1796040000
HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher
CLIENT_LIST,node-01-ovpn-main,203.0.113.10:55123,10.8.0.2,,1500,4500,2026-11-30 11:55:00,1796039700,UNDEF,0,0,AES-256-GCM
CLIENT_LIST,bob,203.0.113.11:55124,10.8.0.3,,300,700,2026-11-30 11:58:00,1796039880,UNDEF,1,1,AES-256-GCM
CLIENT_LIST,UNDEF,203.0.113.12:55125,,,10,20,2026-11-30 11:59:00,1796039940,UNDEF,2,2,
END
`
	sessions, err := ParseStatus2(statusSample)
	if err != nil {
		t.Fatalf("ParseStatus2 failed: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions (UNDEF skipped), got %d", len(sessions))
	}

	tracker := NewTrafficTracker()
	inD, cD, online := tracker.Observe(8, "in-41194-udp", sessions)
	if inD.Up != 1800 || inD.Down != 5200 {
		t.Fatalf("initial inbound delta = %+v, want Up=1800 Down=5200", inD)
	}
	if len(cD) != 2 || len(online) != 2 {
		t.Fatalf("expected 2 client deltas and 2 online, got %d / %d", len(cD), len(online))
	}

	// Second poll: steady growth for node-01-ovpn-main, reconnect reset for bob
	sessions2 := []ClientSession{
		{CommonName: "node-01-ovpn-main", BytesReceived: 2500, BytesSent: 6500, ConnectedSince: 1796039700},
		{CommonName: "bob", BytesReceived: 120, BytesSent: 400, ConnectedSince: 1796040010},
	}
	inD2, cD2, _ := tracker.Observe(8, "in-41194-udp", sessions2)
	if inD2.Up != 1120 || inD2.Down != 2400 {
		t.Fatalf("second inbound delta = %+v, want Up=1120 Down=2400", inD2)
	}
	byEmail := map[string]ClientTrafficDelta{}
	for _, d := range cD2 {
		byEmail[d.Email] = d
	}
	if byEmail["node-01-ovpn-main"].Up != 1000 || byEmail["node-01-ovpn-main"].Down != 2000 {
		t.Fatalf("unexpected delta for node-01-ovpn-main: %+v", byEmail["node-01-ovpn-main"])
	}
	if byEmail["bob"].Up != 120 || byEmail["bob"].Down != 400 {
		t.Fatalf("expected full counter after reconnect for bob, got %+v", byEmail["bob"])
	}
}
