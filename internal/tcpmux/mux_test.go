package tcpmux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func newPipePair(t *testing.T, cfg Config) (*Session, *Session, func()) {
	t.Helper()
	c1, c2 := net.Pipe()
	client := NewClient(c1, cfg)
	server := NewServer(c2, cfg)
	cleanup := func() {
		_ = client.Close()
		_ = server.Close()
	}
	t.Cleanup(cleanup)
	return client, server, cleanup
}

func acceptWithTimeout(t *testing.T, s *Session, timeout time.Duration) *Stream {
	t.Helper()
	ctxDone := make(chan struct{})
	timer := time.AfterFunc(timeout, func() { close(ctxDone) })
	defer timer.Stop()
	st, err := s.AcceptStream(ctxDone)
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}
	return st
}

func TestStreamDataAndHalfClose(t *testing.T) {
	client, server, _ := newPipePair(t, Config{})

	cs, err := client.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	ss := acceptWithTimeout(t, server, 2*time.Second)

	// Client -> server, then client half-closes; server keeps writing.
	payload := bytes.Repeat([]byte("client-data-"), 40000)
	go func() {
		if _, err := cs.Write(payload); err != nil {
			t.Errorf("client Write: %v", err)
			return
		}
		if err := cs.CloseWrite(); err != nil {
			t.Errorf("client CloseWrite: %v", err)
		}
	}()
	got, err := io.ReadAll(ss)
	if err != nil {
		t.Fatalf("server ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("server received %d bytes, want %d", len(got), len(payload))
	}
	reply := bytes.Repeat([]byte("server-reply-"), 10000)
	if _, err := ss.Write(reply); err != nil {
		t.Fatalf("server Write after client FIN: %v", err)
	}
	if err := ss.CloseWrite(); err != nil {
		t.Fatalf("server CloseWrite: %v", err)
	}
	gotReply, err := io.ReadAll(cs)
	if err != nil {
		t.Fatalf("client ReadAll: %v", err)
	}
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("client received %d bytes, want %d", len(gotReply), len(reply))
	}

	// A second stream still works after the first one closed both ways.
	cs2, err := client.OpenStream()
	if err != nil {
		t.Fatalf("second OpenStream: %v", err)
	}
	ss2 := acceptWithTimeout(t, server, 2*time.Second)
	if _, err := cs2.Write([]byte("stream2")); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if err := cs2.CloseWrite(); err != nil {
		t.Fatalf("second CloseWrite: %v", err)
	}
	got2, err := io.ReadAll(ss2)
	if err != nil || string(got2) != "stream2" {
		t.Fatalf("second stream data = %q, %v", got2, err)
	}
}

func TestFlowControlBlocksUntilWindowReturned(t *testing.T) {
	client, server, cleanup := newPipePair(t, Config{})
	cs, err := client.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	ss := acceptWithTimeout(t, server, 2*time.Second)

	// No server reads yet: the writer must stop at the receive window.
	big := make([]byte, streamWindow+64*1024)
	if err := cs.SetWriteDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err := cs.Write(big)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Write without reader: n=%d err=%v, want deadline exceeded", n, err)
	}
	if n > int(streamWindow) {
		t.Fatalf("Write sent %d bytes before window blocked, window is %d", n, streamWindow)
	}
	// Clear the deadline; once the server drains, the rest must flow.
	_ = cs.SetWriteDeadline(time.Time{})
	done := make(chan error, 1)
	go func() {
		_, werr := cs.Write(big[n:])
		done <- werr
	}()
	received, err := io.ReadAll(io.LimitReader(ss, int64(len(big))))
	if err != nil {
		t.Fatalf("server ReadAll: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("remaining Write: %v", err)
	}
	if len(received) != len(big) {
		t.Fatalf("server received %d bytes, want %d", len(received), len(big))
	}
	if !bytes.Equal(received[:n], big[:n]) || !bytes.Equal(received[n:], big[n:]) {
		t.Fatal("received data mismatch")
	}
	cleanup()
}

func TestResetAbortsStream(t *testing.T) {
	client, server, _ := newPipePair(t, Config{})
	cs, err := client.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	ss := acceptWithTimeout(t, server, 2*time.Second)
	if _, err := cs.Write([]byte("before-reset")); err != nil {
		t.Fatal(err)
	}
	// Consume the pre-reset data before resetting so the reset is ordered
	// after it deterministically.
	before := make([]byte, len("before-reset"))
	if _, err := io.ReadFull(ss, before); err != nil || string(before) != "before-reset" {
		t.Fatalf("pre-reset data = %q, %v", before, err)
	}
	cs.Abort()

	buf := make([]byte, 32)
	_ = ss.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ss.Read(buf); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("server Read after reset = %v, want ErrStreamReset", err)
	}
	if _, err := cs.Write([]byte("after-reset")); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("client Write after own abort = %v, want ErrStreamClosed", err)
	}
}

func TestMaxStreamsReset(t *testing.T) {
	c1, c2 := net.Pipe()
	client := NewClient(c1, Config{MaxStreams: 8, AcceptBacklog: 8})
	server := NewServer(c2, Config{MaxStreams: 2, AcceptBacklog: 2})
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	// Hold the accepted streams open so the server limit is reached.
	for range 2 {
		cs, err := client.OpenStream()
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		ss := acceptWithTimeout(t, server, 2*time.Second)
		t.Cleanup(func() {
			cs.Abort()
			ss.Abort()
		})
	}
	third, err := client.OpenStream()
	if err != nil {
		t.Fatalf("third OpenStream: %v", err)
	}
	_ = third.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := third.Read(make([]byte, 1)); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("third stream Read = %v, want ErrStreamReset", err)
	}
}

func TestMalformedFramesCloseSession(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"bad version", []byte{2, frameOpen, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}},
		{"reserved bits", []byte{1, frameOpen, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}},
		{"stream id zero", []byte{1, frameOpen, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"empty data", []byte{1, frameData, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}},
		{"bad window length", []byte{1, frameWindowUpdate, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0}},
		{"open payload", []byte{1, frameOpen, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1}},
		{"oversize", func() []byte {
			hdr := make([]byte, headerLen)
			hdr[0] = 1
			hdr[1] = frameData
			binary.BigEndian.PutUint32(hdr[4:8], 1)
			binary.BigEndian.PutUint32(hdr[8:12], maxFramePayload+1)
			return hdr
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			srv := NewServer(c2, Config{})
			t.Cleanup(func() {
				_ = srv.Close()
				_ = c1.Close()
			})
			go func() {
				_, _ = c1.Write(tc.raw)
			}()
			select {
			case <-srv.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("session did not close on malformed frame")
			}
		})
	}
}

func TestServerRejectsOpenFrame(t *testing.T) {
	c1, c2 := net.Pipe()
	client := NewClient(c1, Config{})
	t.Cleanup(func() { _ = client.Close() })
	srv := NewServer(c2, Config{})
	t.Cleanup(func() { _ = srv.Close() })
	// Writing an Open frame toward the client must fail the client session.
	go func() {
		_, _ = c2.Write([]byte{1, frameOpen, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0})
	}()
	select {
	case <-client.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("client session did not close on server-sent Open")
	}
}
