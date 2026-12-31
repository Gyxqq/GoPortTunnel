package forward

import (
	"net"
	"sync"
	"time"

	"goporttunnel/internal/protocol"
)

type serverUDPKey struct {
	port      uint16
	sessionID uint32
}

type serverUDPSession struct {
	key      serverUDPKey
	conn     *net.UDPConn
	timer    *time.Timer
	lastSeen time.Time
}

// ServerUDP manages connected UDP sockets per (target port, session ID) for
// one tunnel instance. Sessions expire after idle. The send callback sends a
// complete datagram over the tunnel's QUIC connection.
type ServerUDP struct {
	mu          sync.Mutex
	sessions    map[serverUDPKey]*serverUDPSession
	idle        time.Duration
	maxSessions int
	send        func([]byte) error
	onDrop      func(DropReason, uint16)
	wg          sync.WaitGroup
	closed      bool
}

// NewServerUDP creates a per-tunnel UDP session manager.
func NewServerUDP(send func([]byte) error, idle time.Duration, maxSessions int, onDrop func(DropReason, uint16)) *ServerUDP {
	return &ServerUDP{
		sessions:    make(map[serverUDPKey]*serverUDPSession),
		idle:        idle,
		maxSessions: maxSessions,
		send:        send,
		onDrop:      onDrop,
	}
}

func (u *ServerUDP) drop(reason DropReason, port uint16) {
	if u.onDrop != nil {
		u.onDrop(reason, port)
	}
}

// Handle forwards one UDP payload to 127.0.0.1:port using the session
// identified by (port, sessionID), creating the session and connected socket
// on first use.
func (u *ServerUDP) Handle(port uint16, sessionID uint32, payload []byte) {
	if port == 0 {
		u.drop(DropMalformed, 0)
		return
	}
	key := serverUDPKey{port: port, sessionID: sessionID}
	now := time.Now()

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	if s, ok := u.sessions[key]; ok {
		s.lastSeen = now
		s.timer.Reset(u.idle)
		u.mu.Unlock()
		if _, err := s.conn.Write(payload); err != nil {
			u.drop(DropWrite, port)
		}
		return
	}
	if len(u.sessions) >= u.maxSessions {
		u.mu.Unlock()
		u.drop(DropLimit, port)
		return
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		u.mu.Unlock()
		u.drop(DropWrite, port)
		return
	}
	s := &serverUDPSession{key: key, conn: conn, lastSeen: now}
	s.timer = time.AfterFunc(u.idle, func() { u.expire(s) })
	u.sessions[key] = s
	u.wg.Add(1)
	u.mu.Unlock()

	go u.readLoop(s)

	if _, err := conn.Write(payload); err != nil {
		u.drop(DropWrite, port)
	}
}

func (u *ServerUDP) readLoop(s *serverUDPSession) {
	defer u.wg.Done()
	buf := make([]byte, protocol.DatagramHeaderLen+protocol.MaxUDPPayload)
	for {
		n, err := s.conn.Read(buf[protocol.DatagramHeaderLen:])
		if err != nil {
			u.remove(s)
			return
		}
		u.touch(s)
		protocol.PutDatagramHeader(buf[:protocol.DatagramHeaderLen], s.key.port, s.key.sessionID)
		if err := u.send(buf[:protocol.DatagramHeaderLen+n]); err != nil {
			if isDatagramTooLarge(err) {
				u.drop(DropOversize, s.key.port)
				continue
			}
			u.drop(DropWrite, s.key.port)
			u.remove(s)
			return
		}
	}
}

func (u *ServerUDP) touch(s *serverUDPSession) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return
	}
	if cur, ok := u.sessions[s.key]; ok && cur == s {
		s.lastSeen = time.Now()
		s.timer.Reset(u.idle)
	}
}

func (u *ServerUDP) expire(s *serverUDPSession) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return
	}
	if cur, ok := u.sessions[s.key]; !ok || cur != s {
		return
	}
	elapsed := time.Since(s.lastSeen)
	if elapsed >= u.idle {
		delete(u.sessions, s.key)
		s.timer.Stop()
		_ = s.conn.Close()
		return
	}
	// A stale timer callback lost the race with an activity update.
	s.timer.Reset(u.idle - elapsed)
}

func (u *ServerUDP) remove(s *serverUDPSession) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if cur, ok := u.sessions[s.key]; ok {
		if cur != s {
			return
		}
		delete(u.sessions, s.key)
	}
	s.timer.Stop()
	_ = s.conn.Close()
}

// Close stops all sessions, closes their UDP sockets, and waits for read
// loops to exit.
func (u *ServerUDP) Close() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		u.wg.Wait()
		return
	}
	u.closed = true
	for key, s := range u.sessions {
		s.timer.Stop()
		_ = s.conn.Close()
		delete(u.sessions, key)
	}
	u.mu.Unlock()
	u.wg.Wait()
}

// SessionCount reports the number of active sessions.
func (u *ServerUDP) SessionCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.sessions)
}
