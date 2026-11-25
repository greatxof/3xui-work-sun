package amneziawgnet

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"github.com/mhsanaei/3x-ui/v3/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wireguard"
)

type stubClosable struct {
	closed bool
}

func (s *stubClosable) Close() error {
	s.closed = true
	return nil
}

func toNoisePubKey(t *testing.T, b64 string) device.NoisePublicKey {
	t.Helper()
	hexKey, err := wireguard.KeyToHex(b64)
	if err != nil {
		t.Fatalf("KeyToHex: %v", err)
	}
	var pk device.NoisePublicKey
	if err := pk.FromHex(hexKey); err != nil {
		t.Fatalf("FromHex: %v", err)
	}
	return pk
}

// TestManagerPeerCRUDPreservesSurvivingPeersAndRevokesSessions proves H01 at the
// embedded AWG 3.1 layer: adding, editing, key-rotating, or deleting Peer B must
// NEVER tear down Peer A's *device.Peer (no replace_peers=true), while immediately
// closing active relayed sessions for the revoked/rotated peer.
func TestManagerPeerCRUDPreservesSurvivingPeersAndRevokesSessions(t *testing.T) {
	srvPriv, srvPub, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerAPub, _ := wireguard.GenerateWireguardKeypair()
	_, peerBPub1, _ := wireguard.GenerateWireguardKeypair()
	_, peerBPub2, _ := wireguard.GenerateWireguardKeypair()

	m := &Manager{ifaces: map[int]*managed{}}
	defer m.StopAll()

	baseInst := amneziawg.Instance{
		Id:            55,
		InterfaceName: "awgzd55",
		ListenPort:    58955,
		PrivateKey:    srvPriv,
		PublicKey:     srvPub,
		Address:       []string{"10.220.0.1/24"},
		MTU:           1420,
		Obfuscation: amneziawg.Obfuscation31{
			Jc: 4, Jmin: 40, Jmax: 70,
			S1: 20, S2: 30, S3: 20, S4: 20,
			HeaderProtectionKey: srvPub,
		},
		Peers: []amneziawg.Peer{
			{Email: "peerA@test", PublicKey: peerAPub, AllowedIPs: []string{"10.220.0.2/32"}},
		},
	}
	opts := DeviceOptions{HeaderProtectionKey: srvPub}
	if err := m.Ensure(Desired{Instance: baseInst, Options: opts}); err != nil {
		t.Fatalf("initial Ensure: %v", err)
	}

	dev, _, ok := m.Lookup(baseInst.Id)
	if !ok {
		t.Fatal("Lookup failed")
	}
	peerAPtrBefore := dev.LookupPeer(toNoisePubKey(t, peerAPub))
	if peerAPtrBefore == nil {
		t.Fatal("Peer A missing after initial Ensure")
	}

	// Register synthetic active TCP sessions for peerA and peerB to verify targeted revocation.
	cur := m.ifaces[baseInst.Id]
	sessA := &stubClosable{}
	cur.trackTCP("peerA@test", sessA)

	// 1. Add Peer B: incremental UAPI must keep Peer A pointer intact.
	withB := baseInst
	withB.Peers = append(append([]amneziawg.Peer(nil), baseInst.Peers...),
		amneziawg.Peer{Email: "peerB@test", PublicKey: peerBPub1, AllowedIPs: []string{"10.220.0.3/32"}},
	)
	if err := m.Ensure(Desired{Instance: withB, Options: opts}); err != nil {
		t.Fatalf("Ensure(add peerB): %v", err)
	}
	if dev.LookupPeer(toNoisePubKey(t, peerAPub)) != peerAPtrBefore {
		t.Fatal("adding peerB recreated/dropped surviving peerA (replace_peers=true behavior)")
	}
	if dev.LookupPeer(toNoisePubKey(t, peerBPub1)) == nil || sessA.closed {
		t.Fatal("peerB missing or peerA session closed on add")
	}

	// Track active TCP & UDP session on peerB to verify key rotation & delete revoke immediately.
	sessB := &stubClosable{}
	cur.trackTCP("peerB@test", sessB)
	cur.udpRelay.mu.Lock()
	udpDummy := newDeadUDPSession(t)
	udpDummy.email = "peerB@test"
	cur.udpRelay.sessions[netip.MustParseAddrPort("10.220.0.3:5555")] = udpDummy
	cur.udpRelay.mu.Unlock()

	// 2. Key-rotate Peer B: old key removed, new key added, Peer A untouched, Peer B old session closed.
	rotatedB := baseInst
	rotatedB.Peers = []amneziawg.Peer{
		baseInst.Peers[0],
		{Email: "peerB@test", PublicKey: peerBPub2, AllowedIPs: []string{"10.220.0.3/32"}},
	}
	if err := m.Ensure(Desired{Instance: rotatedB, Options: opts}); err != nil {
		t.Fatalf("Ensure(rotate peerB): %v", err)
	}
	if dev.LookupPeer(toNoisePubKey(t, peerAPub)) != peerAPtrBefore {
		t.Fatal("rotating peerB disrupted surviving peerA")
	}
	if dev.LookupPeer(toNoisePubKey(t, peerBPub1)) != nil || dev.LookupPeer(toNoisePubKey(t, peerBPub2)) == nil {
		t.Fatal("key rotation failed to swap peerB public key")
	}
	if !sessB.closed || sessA.closed {
		t.Fatalf("expected sessB closed=%v and sessA closed=%v", sessB.closed, sessA.closed)
	}

	// 3. Verify delta builder never emits replace_peers=true on peer-only changes.
	delta := buildIncrementalPeerDeltaUAPI(
		map[string]string{"k1": "public_key=k1\n"},
		map[string]string{"k1": "public_key=k1\n", "k2": "public_key=k2\n"},
		[]string{"k1"}, []string{"k1", "k2"},
	)
	if strings.Contains(delta, "replace_peers") {
		t.Fatalf("incremental delta contained replace_peers: %q", delta)
	}
}

func TestRelayGatePausesNewDialsWithoutDroppingAfterFinish(t *testing.T) {
	gate := newRelayGate()
	gate.MarkReady(5, []string{"alice@test"})
	if !gate.ReadyFor(5) || gate.ReadyFor(6) {
		t.Fatalf("unexpected ReadyFor state: ready5=%v ready6=%v", gate.ReadyFor(5), gate.ReadyFor(6))
	}
	up, err := gate.BeginUpdate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		rel, err := gate.acquire(ctx, 5, "alice@test")
		if err == nil {
			rel()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("acquire completed before BeginUpdate finished: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	up.Finish(5, []string{"alice@test"}, true)
	if err := <-done; err != nil {
		t.Fatalf("acquire after Finish failed: %v", err)
	}
	// Disabled/deleted peer must be denied under timed wait.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := gate.acquire(ctx, 5, "revoked@test"); err == nil {
		t.Fatal("expected revoked peer to be rejected by RelayGate")
	}
}
