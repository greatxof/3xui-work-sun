package openvpn

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const managementTimeout = 2 * time.Second

type ClientSession struct {
	CommonName     string
	RealAddress    string
	VirtualAddress string
	BytesReceived  int64
	BytesSent      int64
	ConnectedSince int64
}

func ParseStatus2(raw string) ([]ClientSession, error) {
	sessions := make([]ClientSession, 0)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "CLIENT_LIST,") {
			continue
		}
		fields := strings.Split(line, ",")
		// OpenVPN status-version 2 CLIENT_LIST columns:
		// 0:CLIENT_LIST 1:Common Name 2:Real Address 3:Virtual Address
		// 4:Virtual IPv6 5:Bytes Received 6:Bytes Sent 7:Connected Since
		// 8:Connected Since (time_t) 9:Username 10:Client ID 11:Peer ID
		if len(fields) < 9 {
			continue
		}
		cn := strings.TrimSpace(fields[1])
		if cn == "" || cn == "UNDEF" {
			continue
		}
		recvBytes, err1 := strconv.ParseInt(strings.TrimSpace(fields[5]), 10, 64)
		sentBytes, err2 := strconv.ParseInt(strings.TrimSpace(fields[6]), 10, 64)
		connUnix, err3 := strconv.ParseInt(strings.TrimSpace(fields[8]), 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if err3 != nil {
			connUnix = 0
		}
		sessions = append(sessions, ClientSession{
			CommonName:     cn,
			RealAddress:    strings.TrimSpace(fields[2]),
			VirtualAddress: strings.TrimSpace(fields[3]),
			BytesReceived:  recvBytes,
			BytesSent:      sentBytes,
			ConnectedSince: connUnix,
		})
	}
	return sessions, scanner.Err()
}

func ReadStatus2File(path string) ([]ClientSession, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseStatus2(string(raw))
}

func QueryStatus2(port int) ([]ClientSession, error) {
	resp, err := runManagementCommand(port, "status 2")
	if err != nil {
		return nil, err
	}
	return ParseStatus2(resp)
}

func KillClient(port int, commonName string) error {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 {
			return -1
		}
		return r
	}, strings.TrimSpace(commonName))
	if clean == "" {
		return nil
	}
	resp, err := runManagementCommand(port, "kill "+clean)
	if err != nil {
		return err
	}
	if strings.Contains(resp, "ERROR:") && !strings.Contains(resp, "not found") {
		return fmt.Errorf("openvpn management kill %q: %s", clean, strings.TrimSpace(resp))
	}
	return nil
}

func runManagementCommand(port int, command string) (string, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp", addr, managementTimeout)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(managementTimeout))

	reader := bufio.NewReader(conn)
	// Consume banner line if present.
	_, _ = reader.ReadString('\n')

	if _, err := fmt.Fprintf(conn, "%s\n", command); err != nil {
		return "", err
	}

	var out strings.Builder
	isStatus := strings.HasPrefix(command, "status")
	for {
		line, err := reader.ReadString('\n')
		out.WriteString(line)
		trimmed := strings.TrimSpace(line)
		if isStatus {
			if trimmed == "END" || strings.HasPrefix(trimmed, "ERROR:") {
				break
			}
		} else if trimmed != "" {
			break
		}
		if err != nil {
			break
		}
	}
	return out.String(), nil
}

type sessionCursor struct {
	connSince int64
	lastRecv  int64
	lastSent  int64
}

type TrafficTracker struct {
	mu      sync.Mutex
	cursors map[string]sessionCursor
}

func NewTrafficTracker() *TrafficTracker {
	return &TrafficTracker{
		cursors: make(map[string]sessionCursor),
	}
}

func (t *TrafficTracker) Observe(inboundID int, tag string, sessions []ClientSession) (InboundTrafficDelta, []ClientTrafficDelta, []string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var inboundDelta InboundTrafficDelta
	inboundDelta.InboundID = inboundID
	inboundDelta.Tag = tag
	clientDeltas := make([]ClientTrafficDelta, 0, len(sessions))
	online := make([]string, 0, len(sessions))
	activeKeys := make(map[string]struct{}, len(sessions))

	for _, sess := range sessions {
		key := fmt.Sprintf("%d:%s", inboundID, sess.CommonName)
		activeKeys[key] = struct{}{}
		online = append(online, sess.CommonName)

		prev, existed := t.cursors[key]
		var upDelta, downDelta int64
		if !existed || (sess.ConnectedSince > 0 && prev.connSince > 0 && sess.ConnectedSince != prev.connSince) ||
			sess.BytesReceived < prev.lastRecv || sess.BytesSent < prev.lastSent {
			upDelta = max(0, sess.BytesReceived)
			downDelta = max(0, sess.BytesSent)
		} else {
			upDelta = sess.BytesReceived - prev.lastRecv
			downDelta = sess.BytesSent - prev.lastSent
		}
		t.cursors[key] = sessionCursor{
			connSince: sess.ConnectedSince,
			lastRecv:  sess.BytesReceived,
			lastSent:  sess.BytesSent,
		}
		if upDelta > 0 || downDelta > 0 {
			inboundDelta.Up += upDelta
			inboundDelta.Down += downDelta
			clientDeltas = append(clientDeltas, ClientTrafficDelta{
				Email:     sess.CommonName,
				InboundID: inboundID,
				Up:        upDelta,
				Down:      downDelta,
			})
		}
	}

	prefix := fmt.Sprintf("%d:", inboundID)
	for key := range t.cursors {
		if strings.HasPrefix(key, prefix) {
			if _, stillActive := activeKeys[key]; !stillActive {
				delete(t.cursors, key)
			}
		}
	}
	return inboundDelta, clientDeltas, online
}

func (t *TrafficTracker) ForgetInbound(inboundID int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	prefix := fmt.Sprintf("%d:", inboundID)
	for key := range t.cursors {
		if strings.HasPrefix(key, prefix) {
			delete(t.cursors, key)
		}
	}
}
