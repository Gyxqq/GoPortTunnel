package forward

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const relayAbortCode quic.StreamErrorCode = 0x200

// Stream is the transport-independent stream surface used by the forwarding
// code. QUIC bidirectional streams and tcpmux streams both satisfy it.
type Stream interface {
	io.Reader
	io.Writer
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	// CloseWrite half-closes the local write side (FIN).
	CloseWrite() error
	// CancelRead stops local reading without aborting the write direction.
	CancelRead()
	// Abort resets/aborts both directions of the stream.
	Abort()
}

// QUICStream adapts a *quic.Stream to Stream.
type QUICStream struct {
	*quic.Stream
	Code quic.StreamErrorCode
}

// CloseWrite half-closes the QUIC stream's write side with a FIN.
func (s QUICStream) CloseWrite() error { return s.Stream.Close() }

// CancelRead asks the peer to stop sending on the QUIC stream.
func (s QUICStream) CancelRead() { s.Stream.CancelRead(s.Code) }

// Abort cancels both directions of the QUIC stream.
func (s QUICStream) Abort() {
	s.Stream.CancelRead(s.Code)
	s.Stream.CancelWrite(s.Code)
}

// Relay copies data bidirectionally between a tunnel stream and a TCP
// connection and supports TCP half-close in both directions.
//
// On clean EOF in one direction only that direction is shut down: a local
// EOF becomes a stream FIN (CloseWrite), and a stream FIN becomes TCP
// CloseWrite. The other direction keeps flowing until it also finishes.
// On any error both directions are aborted so neither copy goroutine leaks.
// The TCP connection is closed before Relay returns.
func Relay(stream Stream, conn net.Conn) {
	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			stream.Abort()
			_ = conn.Close()
		})
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// client -> target
	go func() {
		defer wg.Done()
		if _, err := io.Copy(conn, stream); err != nil {
			abort()
			return
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	// target -> client
	go func() {
		defer wg.Done()
		if _, err := io.Copy(stream, conn); err != nil {
			abort()
			return
		}
		if err := stream.CloseWrite(); err != nil {
			abort()
		}
	}()

	wg.Wait()
	_ = conn.Close()
}

// DropReason identifies why a UDP packet or session was dropped.
type DropReason uint8

const (
	DropOversize DropReason = iota + 1
	DropMalformed
	DropLimit
	DropUnknown
	DropWrite
)

func isDatagramTooLarge(err error) bool {
	var tooLarge *quic.DatagramTooLargeError
	return errors.As(err, &tooLarge)
}
