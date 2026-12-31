package forward

import (
	"errors"
	"io"
	"net"
	"sync"

	"github.com/quic-go/quic-go"
)

const relayAbortCode quic.StreamErrorCode = 0x200

// Relay copies data bidirectionally between a QUIC stream and a TCP
// connection and supports TCP half-close in both directions.
//
// On clean EOF in one direction only that direction is shut down: a local
// EOF becomes a QUIC FIN (stream.Close), and a QUIC FIN becomes
// TCP CloseWrite. The other direction keeps flowing until it also finishes.
// On any error both directions are aborted so neither copy goroutine leaks.
// The TCP connection is closed before Relay returns.
func Relay(stream *quic.Stream, conn net.Conn) {
	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			_ = conn.Close()
			stream.CancelRead(relayAbortCode)
			stream.CancelWrite(relayAbortCode)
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
		if err := stream.Close(); err != nil {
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
