// Package tcpmux implements the stream multiplexing layer carried inside a
// TLS 1.3 connection when the client selects the TCP tunnel transport. It
// provides client-opened reliable bidirectional streams with per-stream flow
// control, half-close (FIN), reset, and read/write deadlines. All integers on
// the wire are unsigned big-endian.
//
// Frame format (version 1):
//
//	offset  size  field
//	0       1     version (must be 1)
//	1       1     type
//	2       2     reserved (must be 0)
//	4       4     stream ID (never 0)
//	8       4     payload length
//	12      N     payload
//
// Types:
//
//	1 Open           client -> server; payload empty
//	2 Data           either direction; payload is stream bytes
//	3 Fin            either direction; payload empty (half-close write side)
//	4 Reset          either direction; payload empty (abort both sides)
//	5 WindowUpdate   either direction; payload is a uint32 byte credit
package tcpmux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
	"time"
)

const (
	version          uint8 = 1
	headerLen              = 12
	maxFramePayload        = 32 * 1024
	streamWindow     int64 = 256 * 1024
	windowUpdateHalf       = streamWindow / 2
)

const (
	frameOpen         uint8 = 1
	frameData         uint8 = 2
	frameFin          uint8 = 3
	frameReset        uint8 = 4
	frameWindowUpdate uint8 = 5
)

var (
	// ErrSessionClosed is returned when the mux session has been closed.
	ErrSessionClosed = errors.New("tcpmux: session closed")
	// ErrStreamClosed is returned after the local write side has been closed
	// or the stream has been aborted.
	ErrStreamClosed = errors.New("tcpmux: stream closed")
	// ErrStreamReset is returned when the peer reset the stream.
	ErrStreamReset = errors.New("tcpmux: stream reset by peer")
	// ErrProtocol reports a malformed or out-of-contract mux frame.
	ErrProtocol = errors.New("tcpmux: protocol error")
)

// Config tunes a Session. Zero values select defaults.
type Config struct {
	// MaxStreams bounds concurrently active streams (including the control
	// and UDP carrier streams and streams waiting for their first protocol
	// frame). Incoming Open frames beyond the limit are reset.
	MaxStreams int
	// AcceptBacklog bounds streams waiting in AcceptStream.
	AcceptBacklog int
}

func (c Config) withDefaults() Config {
	if c.MaxStreams <= 0 {
		c.MaxStreams = 256
	}
	if c.AcceptBacklog <= 0 {
		c.AcceptBacklog = 64
	}
	return c
}

// Session multiplexes streams over one reliable byte-stream connection.
type Session struct {
	conn     io.ReadWriteCloser
	cfg      Config
	isClient bool

	writeMu sync.Mutex

	mu       sync.Mutex
	streams  map[uint32]*Stream
	nextID   uint32 // client: last opened stream ID
	maxID    uint32 // server: highest accepted stream ID; client: highest opened
	err      error
	closed   bool
	acceptCh chan *Stream

	done        chan struct{}
	readDone    chan struct{}
	closeOnce   sync.Once
	resetTokens chan struct{}
}

// NewClient creates the client side of a mux session. It starts the reader
// goroutine immediately.
func NewClient(conn io.ReadWriteCloser, cfg Config) *Session {
	return newSession(conn, cfg.withDefaults(), true)
}

// NewServer creates the server side of a mux session. It starts the reader
// goroutine immediately.
func NewServer(conn io.ReadWriteCloser, cfg Config) *Session {
	return newSession(conn, cfg.withDefaults(), false)
}

func newSession(conn io.ReadWriteCloser, cfg Config, isClient bool) *Session {
	s := &Session{
		conn:        conn,
		cfg:         cfg,
		isClient:    isClient,
		streams:     make(map[uint32]*Stream),
		acceptCh:    make(chan *Stream, cfg.AcceptBacklog),
		done:        make(chan struct{}),
		readDone:    make(chan struct{}),
		resetTokens: make(chan struct{}, 8),
	}
	go s.readLoop()
	return s
}

// Done is closed when the session has failed or been closed.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err reports the reason the session ended.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	return ErrSessionClosed
}

// Close closes the underlying connection, aborts all streams, and waits for
// the reader goroutine to exit.
func (s *Session) Close() error {
	s.shutdown(ErrSessionClosed)
	<-s.readDone
	return nil
}

func (s *Session) shutdown(err error) {
	if err == nil {
		err = ErrSessionClosed
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.err = err
		streams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint32]*Stream)
		s.mu.Unlock()

		close(s.done)
		_ = s.conn.Close()
		for _, st := range streams {
			st.onSessionClosed(err)
		}
	})
}

func (s *Session) writeFrame(typ uint8, id uint32, payload []byte) error {
	if len(payload) > maxFramePayload {
		return fmt.Errorf("%w: outbound payload too large: %d", ErrProtocol, len(payload))
	}
	var hdr [headerLen]byte
	hdr[0] = version
	hdr[1] = typ
	binary.BigEndian.PutUint32(hdr[4:8], id)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(payload)))

	s.writeMu.Lock()
	err := writeFull(s.conn, hdr[:])
	if err == nil && len(payload) > 0 {
		err = writeFull(s.conn, payload)
	}
	s.writeMu.Unlock()
	if err != nil {
		s.shutdown(fmt.Errorf("write mux frame: %w", err))
	}
	return err
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (s *Session) readFrame() (typ uint8, id uint32, payload []byte, err error) {
	var hdr [headerLen]byte
	if _, err = io.ReadFull(s.conn, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	if hdr[0] != version {
		return 0, 0, nil, fmt.Errorf("%w: unsupported version %d", ErrProtocol, hdr[0])
	}
	typ = hdr[1]
	if binary.BigEndian.Uint16(hdr[2:4]) != 0 {
		return 0, 0, nil, fmt.Errorf("%w: reserved header field is not zero", ErrProtocol)
	}
	id = binary.BigEndian.Uint32(hdr[4:8])
	length := binary.BigEndian.Uint32(hdr[8:12])
	if id == 0 {
		return 0, 0, nil, fmt.Errorf("%w: stream ID 0", ErrProtocol)
	}
	if length > maxFramePayload {
		return 0, 0, nil, fmt.Errorf("%w: frame payload %d exceeds maximum %d", ErrProtocol, length, maxFramePayload)
	}
	switch typ {
	case frameOpen, frameFin, frameReset:
		if length != 0 {
			return 0, 0, nil, fmt.Errorf("%w: frame type %d must have empty payload", ErrProtocol, typ)
		}
	case frameData:
		if length == 0 {
			return 0, 0, nil, fmt.Errorf("%w: empty data frame", ErrProtocol)
		}
	case frameWindowUpdate:
		if length != 4 {
			return 0, 0, nil, fmt.Errorf("%w: window update payload must be 4 bytes", ErrProtocol)
		}
	default:
		return 0, 0, nil, fmt.Errorf("%w: unknown frame type %d", ErrProtocol, typ)
	}
	if length > 0 {
		payload = make([]byte, length)
		if _, err = io.ReadFull(s.conn, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return typ, id, payload, nil
}

func (s *Session) readLoop() {
	defer close(s.readDone)
	for {
		typ, id, payload, err := s.readFrame()
		if err != nil {
			s.shutdown(fmt.Errorf("read mux frame: %w", err))
			return
		}
		if err := s.handleFrame(typ, id, payload); err != nil {
			s.shutdown(err)
			return
		}
	}
}

func (s *Session) handleFrame(typ uint8, id uint32, payload []byte) error {
	switch typ {
	case frameOpen:
		if s.isClient {
			return fmt.Errorf("%w: server sent Open frame", ErrProtocol)
		}
		return s.handleOpen(id)
	case frameData:
		if err := s.validateKnownStream(id); err != nil {
			return err
		}
		if st := s.lookupStream(id); st != nil {
			return st.onData(payload)
		}
		return nil
	case frameFin:
		if err := s.validateKnownStream(id); err != nil {
			return err
		}
		if st := s.lookupStream(id); st != nil {
			st.onFin()
		}
		return nil
	case frameReset:
		if err := s.validateKnownStream(id); err != nil {
			return err
		}
		if st := s.lookupStream(id); st != nil {
			st.onRemoteReset()
		}
		return nil
	case frameWindowUpdate:
		if err := s.validateKnownStream(id); err != nil {
			return err
		}
		inc := binary.BigEndian.Uint32(payload)
		if inc == 0 {
			return fmt.Errorf("%w: zero window update", ErrProtocol)
		}
		if st := s.lookupStream(id); st != nil {
			return st.onWindowUpdate(inc)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown frame type %d", ErrProtocol, typ)
	}
}

// validateKnownStream rejects frames for stream IDs that could not have been
// opened yet. Frames for already-closed streams are ignored by callers.
func (s *Session) validateKnownStream(id uint32) error {
	s.mu.Lock()
	maxID := s.maxID
	s.mu.Unlock()
	if id > maxID {
		return fmt.Errorf("%w: frame for unknown stream %d", ErrProtocol, id)
	}
	return nil
}

func (s *Session) lookupStream(id uint32) *Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

func (s *Session) handleOpen(id uint32) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return s.Err()
	}
	if id <= s.maxID {
		s.mu.Unlock()
		return fmt.Errorf("%w: stream ID %d is not increasing", ErrProtocol, id)
	}
	s.maxID = id
	if len(s.streams) >= s.cfg.MaxStreams {
		s.mu.Unlock()
		s.rejectOpen(id)
		return nil
	}
	st := newStream(s, id)
	s.streams[id] = st
	s.mu.Unlock()

	select {
	case s.acceptCh <- st:
	default:
		s.removeStream(id, st)
		s.rejectOpen(id)
	}
	return nil
}

func (s *Session) rejectOpen(id uint32) {
	select {
	case s.resetTokens <- struct{}{}:
	default:
		// Too many pending resets; the peer's open will time out instead of
		// spawning unbounded goroutines here.
		return
	}
	go func() {
		defer func() { <-s.resetTokens }()
		_ = s.writeFrame(frameReset, id, nil)
	}()
}

func (s *Session) removeStream(id uint32, st *Stream) {
	s.mu.Lock()
	if cur, ok := s.streams[id]; ok && cur == st {
		delete(s.streams, id)
	}
	s.mu.Unlock()
}

// OpenStream opens a new client-initiated stream. Only the client side may
// call OpenStream.
func (s *Session) OpenStream() (*Stream, error) {
	if !s.isClient {
		return nil, errors.New("tcpmux: only the client can open streams")
	}
	s.mu.Lock()
	if s.closed {
		err := s.err
		s.mu.Unlock()
		if err == nil {
			err = ErrSessionClosed
		}
		return nil, err
	}
	if len(s.streams) >= s.cfg.MaxStreams {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: stream limit reached", ErrSessionClosed)
	}
	if s.nextID == math.MaxUint32 {
		s.mu.Unlock()
		err := errors.New("tcpmux: stream ID space exhausted")
		s.shutdown(err)
		return nil, err
	}
	s.nextID++
	id := s.nextID
	st := newStream(s, id)
	s.streams[id] = st
	s.maxID = id
	s.mu.Unlock()

	if err := s.writeFrame(frameOpen, id, nil); err != nil {
		return nil, err
	}
	return st, nil
}

// AcceptStream waits for the next client-opened stream. Only the server side
// may call AcceptStream.
func (s *Session) AcceptStream(ctxDone <-chan struct{}) (*Stream, error) {
	if s.isClient {
		return nil, errors.New("tcpmux: only the server can accept streams")
	}
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.done:
		return nil, s.Err()
	case <-ctxDone:
		return nil, ErrSessionClosed
	}
}

// Stream is one reliable bidirectional byte stream with per-stream flow
// control. It satisfies the forward.Stream-style interface used by the tunnel
// runtime: Read, Write, SetReadDeadline, SetWriteDeadline, CloseWrite,
// CancelRead, and Abort.
type Stream struct {
	sess *Session
	id   uint32

	mu            sync.Mutex
	sendWindow    int64
	recvBuf       bytes.Buffer
	recvUsed      int64 // queued + consumed-but-uncredited bytes
	pendingCredit int64
	localFin      bool
	readDone      bool
	remoteFin     bool
	localReset    bool
	remoteReset   bool
	sessionClosed bool
	sessionErr    error
	readDeadline  time.Time
	writeDeadline time.Time

	readNotify  chan struct{}
	writeNotify chan struct{}
	readOp      sync.Mutex
	writeOp     sync.Mutex
}

func newStream(s *Session, id uint32) *Stream {
	return &Stream{
		sess:        s,
		id:          id,
		sendWindow:  streamWindow,
		readNotify:  make(chan struct{}, 1),
		writeNotify: make(chan struct{}, 1),
	}
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// StreamID returns the numeric stream identifier.
func (st *Stream) StreamID() uint32 { return st.id }

func (st *Stream) onData(payload []byte) error {
	st.mu.Lock()
	if st.sessionClosed || st.localReset || st.remoteReset || st.remoteFin {
		st.mu.Unlock()
		return fmt.Errorf("%w: data frame for stream %d in invalid state", ErrProtocol, st.id)
	}
	if st.readDone {
		// The local reader stopped (CancelRead); discard late bytes without
		// granting credit so the peer's window eventually blocks.
		st.mu.Unlock()
		return nil
	}
	st.recvUsed += int64(len(payload))
	if st.recvUsed > streamWindow {
		st.mu.Unlock()
		return fmt.Errorf("%w: stream %d exceeded receive window", ErrProtocol, st.id)
	}
	st.recvBuf.Write(payload)
	st.mu.Unlock()
	signal(st.readNotify)
	return nil
}

func (st *Stream) onFin() {
	st.mu.Lock()
	if st.remoteFin || st.remoteReset {
		st.mu.Unlock()
		return
	}
	st.remoteFin = true
	st.mu.Unlock()
	signal(st.readNotify)
	st.finishIfDone()
}

func (st *Stream) onRemoteReset() {
	st.mu.Lock()
	if st.remoteReset {
		st.mu.Unlock()
		return
	}
	st.remoteReset = true
	st.readDone = true
	st.recvBuf.Reset()
	st.recvUsed = 0
	st.pendingCredit = 0
	st.mu.Unlock()
	signal(st.readNotify)
	signal(st.writeNotify)
	st.sess.removeStream(st.id, st)
}

func (st *Stream) onWindowUpdate(inc uint32) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sendWindow+int64(inc) > streamWindow {
		return fmt.Errorf("%w: window update exceeds stream window", ErrProtocol)
	}
	st.sendWindow += int64(inc)
	signal(st.writeNotify)
	return nil
}

func (st *Stream) onSessionClosed(err error) {
	st.mu.Lock()
	st.sessionClosed = true
	st.sessionErr = err
	st.readDone = true
	st.recvBuf.Reset()
	st.recvUsed = 0
	st.pendingCredit = 0
	st.mu.Unlock()
	signal(st.readNotify)
	signal(st.writeNotify)
}

// Read implements io.Reader. It returns queued stream bytes, then io.EOF after
// the peer half-closes, or ErrStreamReset after a reset.
func (st *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.readOp.Lock()
	defer st.readOp.Unlock()

	for {
		st.mu.Lock()
		switch {
		case st.sessionClosed:
			err := st.sessionErr
			st.mu.Unlock()
			if err == nil {
				err = ErrSessionClosed
			}
			return 0, err
		case st.localReset:
			st.mu.Unlock()
			return 0, ErrStreamClosed
		case st.remoteReset:
			st.mu.Unlock()
			return 0, ErrStreamReset
		case st.recvBuf.Len() > 0:
			n, _ := st.recvBuf.Read(p)
			st.pendingCredit += int64(n)
			var credit int64
			if st.pendingCredit >= windowUpdateHalf {
				credit = st.pendingCredit
				st.pendingCredit = 0
				st.recvUsed -= credit
			}
			empty := st.recvBuf.Len() == 0
			remoteFin := st.remoteFin
			done := empty && remoteFin
			if done {
				st.readDone = true
			}
			st.mu.Unlock()
			if credit > 0 {
				var payload [4]byte
				binary.BigEndian.PutUint32(payload[:], uint32(credit))
				_ = st.sess.writeFrame(frameWindowUpdate, st.id, payload[:])
			}
			if done {
				st.finishIfDone()
			}
			return n, nil
		case st.remoteFin || st.readDone:
			st.mu.Unlock()
			return 0, io.EOF
		}
		deadline := st.readDeadline
		st.mu.Unlock()

		if err := waitForSignal(st.readNotify, deadline); err != nil {
			return 0, err
		}
	}
}

func (st *Stream) reserve(n int) (int, error) {
	for {
		st.mu.Lock()
		switch {
		case st.sessionClosed:
			err := st.sessionErr
			st.mu.Unlock()
			if err == nil {
				err = ErrSessionClosed
			}
			return 0, err
		case st.localReset:
			st.mu.Unlock()
			return 0, ErrStreamClosed
		case st.remoteReset:
			st.mu.Unlock()
			return 0, ErrStreamReset
		case st.localFin:
			st.mu.Unlock()
			return 0, ErrStreamClosed
		}
		if st.sendWindow > 0 {
			chunk := int64(n)
			if chunk > st.sendWindow {
				chunk = st.sendWindow
			}
			if chunk > maxFramePayload {
				chunk = maxFramePayload
			}
			st.sendWindow -= chunk
			st.mu.Unlock()
			return int(chunk), nil
		}
		deadline := st.writeDeadline
		st.mu.Unlock()
		if err := waitForSignal(st.writeNotify, deadline); err != nil {
			return 0, err
		}
	}
}

// Write implements io.Writer, splitting data into bounded mux frames and
// respecting the peer's per-stream receive window.
func (st *Stream) Write(p []byte) (int, error) {
	st.writeOp.Lock()
	defer st.writeOp.Unlock()
	total := 0
	for len(p) > 0 {
		n, err := st.reserve(len(p))
		if err != nil {
			return total, err
		}
		if err := st.sess.writeFrame(frameData, st.id, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// CloseWrite half-closes the local write side by sending a FIN after all
// previously written data. Reads continue until the peer closes.
func (st *Stream) CloseWrite() error {
	st.mu.Lock()
	if st.localReset || st.sessionClosed {
		err := stErrLocked(st)
		st.mu.Unlock()
		return err
	}
	if st.localFin {
		st.mu.Unlock()
		return nil
	}
	st.localFin = true
	st.mu.Unlock()

	err := st.sess.writeFrame(frameFin, st.id, nil)
	st.finishIfDone()
	return err
}

// CancelRead stops local reading without notifying the peer. The stream state
// is released once the peer closes or resets its side.
func (st *Stream) CancelRead() {
	st.mu.Lock()
	st.readDone = true
	st.recvBuf.Reset()
	st.recvUsed = 0
	st.pendingCredit = 0
	st.mu.Unlock()
	signal(st.readNotify)
	st.finishIfDone()
}

// Abort resets the stream in both directions, informs the peer, and releases
// the stream state.
func (st *Stream) Abort() {
	st.mu.Lock()
	if st.localReset {
		st.mu.Unlock()
		return
	}
	st.localReset = true
	st.readDone = true
	st.recvBuf.Reset()
	st.recvUsed = 0
	st.pendingCredit = 0
	alreadyClosed := st.sessionClosed
	st.mu.Unlock()
	signal(st.readNotify)
	signal(st.writeNotify)
	st.sess.removeStream(st.id, st)
	if !alreadyClosed {
		_ = st.sess.writeFrame(frameReset, st.id, nil)
	}
}

func (st *Stream) finishIfDone() {
	st.mu.Lock()
	done := st.localReset || st.remoteReset ||
		(st.localFin && st.readDone && (st.remoteFin || st.sessionClosed))
	st.mu.Unlock()
	if done {
		st.sess.removeStream(st.id, st)
	}
}

func stErrLocked(st *Stream) error {
	if st.sessionClosed {
		if st.sessionErr != nil {
			return st.sessionErr
		}
		return ErrSessionClosed
	}
	if st.remoteReset {
		return ErrStreamReset
	}
	return ErrStreamClosed
}

// SetReadDeadline sets the deadline for blocked Read calls. A zero time
// disables the deadline.
func (st *Stream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDeadline = t
	st.mu.Unlock()
	signal(st.readNotify)
	return nil
}

// SetWriteDeadline sets the deadline for Write calls blocked on the flow
// control window. A zero time disables the deadline.
func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.mu.Lock()
	st.writeDeadline = t
	st.mu.Unlock()
	signal(st.writeNotify)
	return nil
}

func waitForSignal(ch <-chan struct{}, deadline time.Time) error {
	if deadline.IsZero() {
		<-ch
		return nil
	}
	d := time.Until(deadline)
	if d <= 0 {
		return os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ch:
		return nil
	case <-timer.C:
		return os.ErrDeadlineExceeded
	}
}

// Close is an alias for Abort used by generic io.ReadWriteCloser callers.
func (st *Stream) Close() error {
	st.Abort()
	return nil
}
