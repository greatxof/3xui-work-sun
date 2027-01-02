package xray

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/dokodemo"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

func startInProcessXray(t *testing.T, cfgMap map[string]any) *core.Instance {
	t.Helper()
	ensureXrayAssetLocation()
	raw, err := json.Marshal(cfgMap)
	if err != nil {
		t.Fatalf("marshal xray config: %v", err)
	}
	parsed := &conf.Config{}
	if err := json.Unmarshal(raw, parsed); err != nil {
		t.Fatalf("unmarshal into conf.Config: %v\njson=%s", err, string(raw))
	}
	pbCfg, err := parsed.Build()
	if err != nil {
		t.Fatalf("build xray protobuf config: %v\njson=%s", err, string(raw))
	}
	inst, err := core.New(pbCfg)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start: %v", err)
	}
	t.Cleanup(func() {
		_ = inst.Close()
	})
	return inst
}

func reserveLoopbackTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func reserveLoopbackUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

// socks5HTTPGet dials a SOCKS5 noauth proxy on 127.0.0.1:socksPort, requests CONNECT to dstHost:dstPort,
// and executes a minimal HTTP/1.1 GET /, returning the response body or an error.
func socks5HTTPGet(socksPort int, dstHost string, dstPort int, timeout time.Duration) (string, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return "", err
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		return "", err
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		return "", fmt.Errorf("unexpected socks5 greeting: %v", greet)
	}

	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00})
	if ip := net.ParseIP(dstHost); ip != nil && ip.To4() != nil {
		req.WriteByte(0x01)
		req.Write(ip.To4())
	} else {
		req.WriteByte(0x03)
		req.WriteByte(byte(len(dstHost)))
		req.WriteString(dstHost)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(dstPort))
	req.Write(portBuf[:])
	if _, err := conn.Write(req.Bytes()); err != nil {
		return "", err
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", err
	}
	if hdr[1] != 0x00 {
		return "", fmt.Errorf("socks5 connect rejected with rep=%d", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		if _, err := io.CopyN(io.Discard, conn, 4+2); err != nil {
			return "", err
		}
	case 0x04:
		if _, err := io.CopyN(io.Discard, conn, 16+2); err != nil {
			return "", err
		}
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return "", err
		}
		if _, err := io.CopyN(io.Discard, conn, int64(dlen[0])+2); err != nil {
			return "", err
		}
	}

	httpReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", dstHost, dstPort)
	if _, err := conn.Write([]byte(httpReq)); err != nil {
		return "", err
	}
	rawResp, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	if len(rawResp) == 0 {
		return "", io.EOF
	}
	return string(rawResp), nil
}

// TestVlessSimpleReversePortalBridgeE2E boots real in-process Portal and Bridge instances on
// xray-core v26.11.9 and proves:
//  1. Reverse Exit routes client traffic end-to-end (Portal -> Bridge -> Target) while blocking
//     unapproved loopback/private ports on Bridge via direct-exit finalRules;
//  2. Reverse Publish (TCP & UDP) exposes the exact target IP:port via direct-publish-<id>
//     (redirect + whitelist-only finalRules matching network) while refusing neighbor ports;
//  3. Portal's anti-ingress rule (inboundTag: ["REVERSE-PORTAL-*"] -> blocked) plus Xray's
//     protocol-level RequestCommandRvs guard reject forward-proxy attempts from Bridge's UUID
//     without disturbing the active reverse tunnel.
func TestVlessSimpleReversePortalBridgeE2E(t *testing.T) {
	// 1. Local target servers on the "Bridge" side and a sensitive internal panel mock on "Portal".
	exitTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exitTargetLn.Close() })
	exitTargetPort := exitTargetLn.Addr().(*net.TCPAddr).Port
	exitSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("REVERSE_EXIT_OK"))
		}),
	}
	go func() { _ = exitSrv.Serve(exitTargetLn) }()
	t.Cleanup(func() { _ = exitSrv.Close() })

	pubTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pubTargetLn.Close() })
	pubTargetPort := pubTargetLn.Addr().(*net.TCPAddr).Port
	pubSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("PUBLISHED_APP_OK"))
		}),
	}
	go func() { _ = pubSrv.Serve(pubTargetLn) }()
	t.Cleanup(func() { _ = pubSrv.Close() })

	var forbiddenHits atomic.Int32
	forbiddenLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = forbiddenLn.Close() })
	forbiddenPort := forbiddenLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := forbiddenLn.Accept()
			if aErr != nil {
				return
			}
			forbiddenHits.Add(1)
			_ = c.Close()
		}
	}()

	var portalSecretPanelHits atomic.Int32
	portalPanelLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = portalPanelLn.Close() })
	portalPanelPort := portalPanelLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := portalPanelLn.Accept()
			if aErr != nil {
				return
			}
			portalSecretPanelHits.Add(1)
			_ = c.Close()
		}
	}()

	// UDP echo server on Bridge for UDP Reverse Publish check.
	udpTargetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpTargetConn.Close() })
	udpTargetPort := udpTargetConn.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := udpTargetConn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			_, _ = udpTargetConn.WriteTo(append([]byte("UDP_OK:"), buf[:n]...), addr)
		}
	}()

	portalXhttpPort := reserveLoopbackTCPPort(t)
	portalVisionMuxPort := reserveLoopbackTCPPort(t)
	clientExitSocksPort := reserveLoopbackTCPPort(t)
	pubTcpListenPort := reserveLoopbackTCPPort(t)
	pubTamperedSocksPort := reserveLoopbackTCPPort(t)
	pubUdpListenPort := reserveLoopbackUDPPort(t)
	evilForwardSocksPort := reserveLoopbackTCPPort(t)

	const (
		exitBridgeUUID = "11111111-2222-4333-8444-555555555555"
		pubTcpUUID     = "22222222-3333-4444-8555-666666666666"
		pubUdpUUID     = "33333333-4444-4555-8666-777777777777"
		pubGuardUUID   = "44444444-5555-4666-8777-888888888888"
	)

	// 2. Start Portal instance with dedicated REVERSE-PORTAL-* inbounds and anti-ingress rule.
	portalCfg := map[string]any{
		"log": map[string]any{"loglevel": "error"},
		"inbounds": []any{
			map[string]any{
				"tag":      "REVERSE-PORTAL-HOME1-XHTTP",
				"listen":   "127.0.0.1",
				"port":     portalXhttpPort,
				"protocol": "vless",
				"settings": map[string]any{
					"decryption": "none",
					"clients": []any{
						map[string]any{
							"id":      exitBridgeUUID,
							"email":   "rev-bridge-home1-xhttp@internal",
							"reverse": map[string]any{"tag": "rev-out-home1"},
						},
					},
				},
				"streamSettings": map[string]any{
					"network":  "xhttp",
					"security": "none",
					"xhttpSettings": map[string]any{
						"path": "/assets/rx-home1-a1b2c3d4e5f6/",
						"mode": "stream-up",
					},
				},
			},
			map[string]any{
				"tag":      "REVERSE-PORTAL-VISION-MUX",
				"listen":   "127.0.0.1",
				"port":     portalVisionMuxPort,
				"protocol": "vless",
				"settings": map[string]any{
					"decryption": "none",
					"clients": []any{
						map[string]any{
							"id":      pubTcpUUID,
							"email":   "rev-pub-app1@internal",
							"reverse": map[string]any{"tag": "rev-out-pub-app1"},
						},
						map[string]any{
							"id":      pubUdpUUID,
							"email":   "rev-pub-udp1@internal",
							"reverse": map[string]any{"tag": "rev-out-pub-udp1"},
						},
						map[string]any{
							"id":      pubGuardUUID,
							"email":   "rev-pub-guard@internal",
							"reverse": map[string]any{"tag": "rev-out-pub-guard"},
						},
					},
				},
				"streamSettings": map[string]any{"network": "tcp", "security": "none"},
			},
			// Client inbound routed into Reverse Exit (rev-out-home1)
			map[string]any{
				"tag":      "REVERSE-HOME1-SOCKS",
				"listen":   "127.0.0.1",
				"port":     clientExitSocksPort,
				"protocol": "socks",
				"settings": map[string]any{"auth": "noauth", "udp": true},
			},
			// Reverse Publish TCP dokodemo-door on Portal
			map[string]any{
				"tag":      "REVERSE-PUB-APP1-HTTPS",
				"listen":   "127.0.0.1",
				"port":     pubTcpListenPort,
				"protocol": "dokodemo-door",
				"settings": map[string]any{
					"address": "127.0.0.1",
					"port":    pubTargetPort,
					"network": "tcp",
				},
			},
			// Reverse Publish UDP dokodemo-door on Portal
			map[string]any{
				"tag":      "REVERSE-PUB-UDP1-L4",
				"listen":   "127.0.0.1",
				"port":     pubUdpListenPort,
				"protocol": "dokodemo-door",
				"settings": map[string]any{
					"address": "127.0.0.1",
					"port":    udpTargetPort,
					"network": "udp",
				},
			},
			// Simulated compromised Portal SOCKS trying to pivot to forbiddenPort over pubGuard tunnel
			map[string]any{
				"tag":      "TAMPERED-PORTAL-PIVOT",
				"listen":   "127.0.0.1",
				"port":     pubTamperedSocksPort,
				"protocol": "socks",
				"settings": map[string]any{"auth": "noauth", "udp": false},
			},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]any{
					"finalRules": []any{
						map[string]any{"action": "block", "ip": []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"}},
						map[string]any{"action": "allow"},
					},
				},
			},
			map[string]any{"tag": "blocked", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				// Anti-ingress rule: blocks any direct forward traffic from REVERSE-PORTAL-* without breaking RequestCommandRvs!
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"REVERSE-PORTAL-VISION-MUX", "REVERSE-PORTAL-HOME1-XHTTP"},
					"outboundTag": "blocked",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"REVERSE-HOME1-SOCKS"},
					"outboundTag": "rev-out-home1",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"REVERSE-PUB-APP1-HTTPS"},
					"outboundTag": "rev-out-pub-app1",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"REVERSE-PUB-UDP1-L4"},
					"outboundTag": "rev-out-pub-udp1",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"TAMPERED-PORTAL-PIVOT"},
					"outboundTag": "rev-out-pub-guard",
				},
			},
		},
	}
	startInProcessXray(t, portalCfg)

	// 3. Start Bridge instance with isolated direct-exit and per-publish direct-publish-<id> freedom outbounds.
	bridgeCfg := map[string]any{
		"log": map[string]any{"loglevel": "error"},
		"outbounds": []any{
			map[string]any{
				"tag":      "bridge-exit-xhttp",
				"protocol": "vless",
				"settings": map[string]any{
					"address":    "127.0.0.1",
					"port":       portalXhttpPort,
					"id":         exitBridgeUUID,
					"encryption": "none",
					"reverse":    map[string]any{"tag": "rev-exit-in-home1"},
				},
				"streamSettings": map[string]any{
					"network":  "xhttp",
					"security": "none",
					"xhttpSettings": map[string]any{
						"path": "/assets/rx-home1-a1b2c3d4e5f6/",
						"mode": "stream-up",
					},
				},
			},
			map[string]any{
				"tag":      "bridge-pub-app1",
				"protocol": "vless",
				"settings": map[string]any{
					"address":    "127.0.0.1",
					"port":       portalVisionMuxPort,
					"id":         pubTcpUUID,
					"encryption": "none",
					"reverse":    map[string]any{"tag": "rev-pub-in-app1"},
				},
				"streamSettings": map[string]any{"network": "tcp", "security": "none"},
			},
			map[string]any{
				"tag":      "bridge-pub-udp1",
				"protocol": "vless",
				"settings": map[string]any{
					"address":    "127.0.0.1",
					"port":       portalVisionMuxPort,
					"id":         pubUdpUUID,
					"encryption": "none",
					"reverse":    map[string]any{"tag": "rev-pub-in-udp1"},
				},
				"streamSettings": map[string]any{"network": "tcp", "security": "none"},
			},
			// Guard tunnel WITHOUT redirect to prove whitelist-only finalRules alone refuses neighbor ports!
			map[string]any{
				"tag":      "bridge-pub-guard",
				"protocol": "vless",
				"settings": map[string]any{
					"address":    "127.0.0.1",
					"port":       portalVisionMuxPort,
					"id":         pubGuardUUID,
					"encryption": "none",
					"reverse":    map[string]any{"tag": "rev-pub-in-guard"},
				},
				"streamSettings": map[string]any{"network": "tcp", "security": "none"},
			},
			// Isolated direct-exit: in loopback lab we allow ONLY exitTargetPort and block every other 127.0.0.0/8 port (including forbiddenPort).
			map[string]any{
				"tag":      "direct-exit",
				"protocol": "freedom",
				"settings": map[string]any{
					"finalRules": []any{
						map[string]any{
							"action":  "allow",
							"network": "tcp",
							"port":    fmt.Sprintf("%d", exitTargetPort),
							"ip":      []string{"127.0.0.1/32"},
						},
						map[string]any{
							"action": "block",
							"ip":     []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"},
						},
						map[string]any{"action": "allow"},
					},
				},
			},
			// Isolated direct-publish-app1: dual lock (redirect + whitelist-only finalRules with network="tcp").
			map[string]any{
				"tag":      "direct-publish-app1",
				"protocol": "freedom",
				"settings": map[string]any{
					"redirect": fmt.Sprintf("127.0.0.1:%d", pubTargetPort),
					"finalRules": []any{
						map[string]any{
							"action":  "allow",
							"network": "tcp",
							"port":    fmt.Sprintf("%d", pubTargetPort),
							"ip":      []string{"127.0.0.1/32"},
						},
					},
				},
			},
			// Isolated direct-publish-udp1: dual lock with network="udp".
			map[string]any{
				"tag":      "direct-publish-udp1",
				"protocol": "freedom",
				"settings": map[string]any{
					"redirect": fmt.Sprintf("127.0.0.1:%d", udpTargetPort),
					"finalRules": []any{
						map[string]any{
							"action":  "allow",
							"network": "udp",
							"port":    fmt.Sprintf("%d", udpTargetPort),
							"ip":      []string{"127.0.0.1/32"},
						},
					},
				},
			},
			// Whitelist-only finalRules locked to pubTargetPort (no redirect) to prove neighbor port refusal.
			map[string]any{
				"tag":      "direct-publish-guard",
				"protocol": "freedom",
				"settings": map[string]any{
					"finalRules": []any{
						map[string]any{
							"action":  "allow",
							"network": "tcp",
							"port":    fmt.Sprintf("%d", pubTargetPort),
							"ip":      []string{"127.0.0.1/32"},
						},
					},
				},
			},
			map[string]any{"tag": "blocked", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"rev-exit-in-home1"},
					"outboundTag": "direct-exit",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"rev-pub-in-app1"},
					"outboundTag": "direct-publish-app1",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"rev-pub-in-udp1"},
					"outboundTag": "direct-publish-udp1",
				},
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"rev-pub-in-guard"},
					"outboundTag": "direct-publish-guard",
				},
			},
		},
	}
	startInProcessXray(t, bridgeCfg)

	// Wait for Bridge's periodic monitorTask to establish the VLESS Reverse mux streams to Portal.
	deadline := time.Now().Add(8 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		body, gErr := socks5HTTPGet(clientExitSocksPort, "127.0.0.1", exitTargetPort, 1500*time.Millisecond)
		if gErr == nil && strings.Contains(body, "REVERSE_EXIT_OK") {
			lastErr = nil
			break
		}
		lastErr = gErr
		time.Sleep(150 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("Reverse Exit over XHTTP did not come up in time: %v", lastErr)
	}

	// Verify Reverse Exit blocks neighbor loopback port on Bridge via direct-exit finalRules.
	if body, bErr := socks5HTTPGet(clientExitSocksPort, "127.0.0.1", forbiddenPort, 1200*time.Millisecond); bErr == nil && strings.Contains(body, "HTTP/") {
		t.Fatalf("expected direct-exit finalRules to block forbidden loopback port %d, got response: %s", forbiddenPort, body)
	}
	if hits := forbiddenHits.Load(); hits != 0 {
		t.Fatalf("forbidden loopback port received %d hits via direct-exit, want 0", hits)
	}

	// Verify TCP Reverse Publish reaches pubTargetPort cleanly.
	httpClient := &http.Client{Timeout: 3 * time.Second}
	var pubBody string
	for range 15 {
		resp, pErr := httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/", pubTcpListenPort))
		if pErr == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && string(raw) == "PUBLISHED_APP_OK" {
				pubBody = string(raw)
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if pubBody != "PUBLISHED_APP_OK" {
		t.Fatalf("TCP Reverse Publish body = %q, want PUBLISHED_APP_OK", pubBody)
	}

	// Verify TCP Reverse Publish whitelist-only finalRules refuses neighbor port while allowing pubTargetPort.
	var guardAllowedOK bool
	for range 15 {
		body, gErr := socks5HTTPGet(pubTamperedSocksPort, "127.0.0.1", pubTargetPort, 1500*time.Millisecond)
		if gErr == nil && strings.Contains(body, "PUBLISHED_APP_OK") {
			guardAllowedOK = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !guardAllowedOK {
		t.Fatal("guard tunnel did not allow whitelisted pubTargetPort")
	}
	if body, fErr := socks5HTTPGet(pubTamperedSocksPort, "127.0.0.1", forbiddenPort, 1200*time.Millisecond); fErr == nil && strings.Contains(body, "HTTP/") {
		t.Fatalf("whitelist-only finalRules failed to refuse neighbor port %d: %s", forbiddenPort, body)
	}
	if hits := forbiddenHits.Load(); hits != 0 {
		t.Fatalf("neighbor forbidden port received %d hits via Reverse Publish, want 0", hits)
	}

	// Verify UDP Reverse Publish ("network": "udp") passes UDP datagrams end-to-end.
	var udpEcho string
	for range 15 {
		uConn, uErr := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", pubUdpListenPort), time.Second)
		if uErr == nil {
			_ = uConn.SetDeadline(time.Now().Add(900 * time.Millisecond))
			_, _ = uConn.Write([]byte("ping-v116"))
			reply := make([]byte, 128)
			if n, rErr := uConn.Read(reply); rErr == nil && string(reply[:n]) == "UDP_OK:ping-v116" {
				udpEcho = string(reply[:n])
				_ = uConn.Close()
				break
			}
			_ = uConn.Close()
		}
		time.Sleep(150 * time.Millisecond)
	}
	if udpEcho != "UDP_OK:ping-v116" {
		t.Fatalf("UDP Reverse Publish reply = %q, want UDP_OK:ping-v116", udpEcho)
	}

	// 4. Compromised Bridge test: attempt to use pubTcpUUID as a normal forward-proxy VLESS client
	// to pivot into Portal's internal 127.0.0.1:<portalPanelPort>.
	evilClientCfg := map[string]any{
		"log": map[string]any{"loglevel": "error"},
		"inbounds": []any{
			map[string]any{
				"tag":      "evil-socks",
				"listen":   "127.0.0.1",
				"port":     evilForwardSocksPort,
				"protocol": "socks",
				"settings": map[string]any{"auth": "noauth", "udp": false},
			},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "evil-forward-vless",
				"protocol": "vless",
				"settings": map[string]any{
					"address":    "127.0.0.1",
					"port":       portalVisionMuxPort,
					"id":         pubTcpUUID,
					"encryption": "none",
				},
				"streamSettings": map[string]any{"network": "tcp", "security": "none"},
			},
		},
	}
	startInProcessXray(t, evilClientCfg)

	if body, eErr := socks5HTTPGet(evilForwardSocksPort, "127.0.0.1", portalPanelPort, 1200*time.Millisecond); eErr == nil && len(body) > 0 {
		t.Fatalf("compromised bridge forward-proxy attempt unexpectedly succeeded: %s", body)
	}
	if hits := portalSecretPanelHits.Load(); hits != 0 {
		t.Fatalf("Portal secret loopback panel received %d hits from Bridge UUID, want 0", hits)
	}
}
