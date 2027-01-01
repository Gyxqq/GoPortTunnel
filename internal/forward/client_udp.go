package forward

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"goporttunnel/internal/protocol"
)

// ClientUDPKey identifies a client UDP session by local listener address
// (including bind IP and port) and original datagram source address (IP and
// port). LocalAddr keeps sessions separate when multiple bind addresses use
// the same local port number.
type ClientUDPKey struct {
	LocalPort uint16
	LocalAddr netip.AddrPort
	Src       netip.AddrPort
}

type clientUDPResponseKey struct {
	TargetPort uint16
	SessionID  uint32
}

type clientUDPSession struct {
	key        ClientUDPKey
	targetPort uint16
	sessionID  uint32
	conn       *net.UDPConn
	timer      *time.Timer
	lastSeen   time.Time
}

// ClientUDP allocates UDP session IDs per local listener/source and maps
// responses back to the local UDP socket and original source address. Each
// tunnel instance has its own manager.
type ClientUDP struct {
	mu          sync.Mutex
	idle        time.Duration
	maxSessions int
	send        func([]byte) error
	onDrop      func(DropReason, uint16)
	sessions    map[ClientUDPKey]*clientUDPSession
	responses   map[clientUDPResponseKey]*clientUDPSession
	nextID      uint32
	closed      bool
}

// NewClientUDP creates a per-tunnel client UDP session manager.
func NewClientUDP(send func([]byte) error, idle time.Duration, maxSessions int, onDrop func(DropReason, uint16)) *ClientUDP {
	return &ClientUDP{
		idle:        idle,
		maxSessions: maxSessions,
		send:        send,
		onDrop:      onDrop,
		sessions:    make(map[ClientUDPKey]*clientUDPSession),
		responses:   make(map[clientUDPResponseKey]*clientUDPSession),
	}
}

func (u *ClientUDP) drop(reason DropReason, port uint16) {
	if u.onDrop != nil {
		u.onDrop(reason, port)
	}
}

// Forward sends datagram (with a header slot at [0:8] and payload in
// datagram[8:]) for an outbound local UDP datagram. It allocates or reuses the
// session for (localPort, targetPort, src), writes the session ID header into
// datagram, and calls send. Oversized datagrams are dropped and reported via
// the drop callback.
func (u *ClientUDP) Forward(localPort, targetPort uint16, conn *net.UDPConn, src netip.AddrPort, datagram []byte) error {
	if localPort == 0 || targetPort == 0 || len(datagram) < protocol.DatagramHeaderLen {
		u.drop(DropMalformed, localPort)
		return nil
	}
	localAddr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	key := ClientUDPKey{LocalPort: localPort, LocalAddr: localAddr, Src: src}
	now := time.Now()

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil
	}
	s, ok := u.sessions[key]
	if ok {
		if s.targetPort != targetPort {
			u.mu.Unlock()
			u.drop(DropMalformed, localPort)
			return nil
		}
		s.lastSeen = now
		s.timer.Reset(u.idle)
	} else {
		if len(u.sessions) >= u.maxSessions {
			u.mu.Unlock()
			u.drop(DropLimit, localPort)
			return nil
		}
		id := u.allocIDLocked(targetPort)
		s = &clientUDPSession{
			key:        key,
			targetPort: targetPort,
			sessionID:  id,
			conn:       conn,
			lastSeen:   now,
		}
		s.timer = time.AfterFunc(u.idle, func() { u.expire(s) })
		u.sessions[key] = s
		u.responses[clientUDPResponseKey{TargetPort: targetPort, SessionID: id}] = s
	}
	sessionID := s.sessionID
	u.mu.Unlock()

	protocol.PutDatagramHeader(datagram[:protocol.DatagramHeaderLen], targetPort, sessionID)
	if err := u.send(datagram); err != nil {
		if isDatagramTooLarge(err) {
			u.drop(DropOversize, localPort)
			return nil
		}
		u.drop(DropWrite, localPort)
		return err
	}
	return nil
}

func (u *ClientUDP) allocIDLocked(targetPort uint16) uint32 {
	for {
		u.nextID++
		if u.nextID == 0 {
			u.nextID = 1
		}
		if _, exists := u.responses[clientUDPResponseKey{TargetPort: targetPort, SessionID: u.nextID}]; !exists {
			return u.nextID
		}
	}
}

// HandleResponse processes one datagram received from the server and writes
// its payload back to the originating local UDP source.
func (u *ClientUDP) HandleResponse(raw []byte) {
	port, sessionID, payload, err := protocol.DecodeDatagram(raw)
	if err != nil {
		u.drop(DropMalformed, 0)
		return
	}
	key := clientUDPResponseKey{TargetPort: port, SessionID: sessionID}
	now := time.Now()

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	s, ok := u.responses[key]
	if !ok {
		u.mu.Unlock()
		u.drop(DropUnknown, port)
		return
	}
	s.lastSeen = now
	s.timer.Reset(u.idle)
	conn := s.conn
	src := s.key.Src
	u.mu.Unlock()

	if _, err := conn.WriteToUDPAddrPort(payload, src); err != nil {
		u.drop(DropWrite, port)
	}
}

func (u *ClientUDP) expire(s *clientUDPSession) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return
	}
	respKey := clientUDPResponseKey{TargetPort: s.targetPort, SessionID: s.sessionID}
	if cur, ok := u.sessions[s.key]; !ok || cur != s {
		return
	}
	if u.responses[respKey] != s {
		return
	}
	elapsed := time.Since(s.lastSeen)
	if elapsed >= u.idle {
		delete(u.sessions, s.key)
		delete(u.responses, respKey)
		s.timer.Stop()
		return
	}
	s.timer.Reset(u.idle - elapsed)
}

// Close stops all session timers and forgets all sessions.
func (u *ClientUDP) Close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return
	}
	u.closed = true
	for k, s := range u.sessions {
		s.timer.Stop()
		delete(u.sessions, k)
	}
	for k := range u.responses {
		delete(u.responses, k)
	}
}

// SessionCount reports the number of active sessions.
func (u *ClientUDP) SessionCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.sessions)
}
