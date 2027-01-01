package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func frameBytes(t *testing.T, version, typ byte, reserved uint16, length uint32, payload []byte) []byte {
	t.Helper()
	buf := make([]byte, FrameHeaderLen+len(payload))
	buf[0] = version
	buf[1] = typ
	binary.BigEndian.PutUint16(buf[2:4], reserved)
	binary.BigEndian.PutUint32(buf[4:8], length)
	copy(buf[FrameHeaderLen:], payload)
	return buf
}

func TestFrameRoundTrip(t *testing.T) {
	payloads := [][]byte{nil, {}, []byte("hello"), bytes.Repeat([]byte{0xAB}, 1024)}
	types := []uint8{FrameAuth, FrameAuthOK, FrameError, FrameTCPOpen, FrameTCPOK, FramePing, FramePong, FrameUDPStream, FrameDatagram}
	for _, typ := range types {
		for _, payload := range payloads {
			var buf bytes.Buffer
			if err := WriteFrame(&buf, typ, payload); err != nil {
				t.Fatalf("WriteFrame(type=%d,len=%d): %v", typ, len(payload), err)
			}
			if buf.Len() < FrameHeaderLen || buf.Bytes()[0] != Version || buf.Bytes()[1] != typ {
				t.Fatalf("header mismatch: %x", buf.Bytes()[:FrameHeaderLen])
			}
			got, err := ReadFrame(&buf, MaxFramePayload)
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}
			if got.Version != Version || got.Type != typ || !bytes.Equal(got.Payload, payload) {
				t.Fatalf("round trip mismatch: got %+v want type=%d payload=%x", got, typ, payload)
			}
		}
	}
	if err := WriteFrame(io.Discard, FramePing, make([]byte, MaxFramePayload+1)); err == nil {
		t.Fatal("WriteFrame accepted oversized payload")
	}
}

func TestDatagramFrameLimit(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5A}, MaxDatagramPayload)
	if err := WriteFrame(io.Discard, FrameDatagram, payload); err == nil {
		t.Fatal("WriteFrame accepted a datagram payload above MaxFramePayload")
	}
	var buf bytes.Buffer
	if err := WriteFrameLimit(&buf, FrameDatagram, payload, MaxDatagramPayload); err != nil {
		t.Fatalf("WriteFrameLimit: %v", err)
	}
	frame, err := ReadFrame(&buf, MaxDatagramPayload)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if frame.Type != FrameDatagram || !bytes.Equal(frame.Payload, payload) {
		t.Fatalf("datagram frame round trip mismatch: type=%d len=%d", frame.Type, len(frame.Payload))
	}
	if err := WriteFrameLimit(io.Discard, FrameDatagram, make([]byte, MaxDatagramPayload+1), MaxDatagramPayload); err == nil {
		t.Fatal("WriteFrameLimit accepted an oversized datagram")
	}
	raw := bytes.NewReader(frameBytes(t, Version, FrameDatagram, 0, MaxDatagramPayload+1, nil))
	if _, err := ReadFrame(raw, MaxDatagramPayload); err == nil {
		t.Fatal("ReadFrame accepted an oversized datagram length")
	}
}

func TestReadFrameRejectsBeforeAllocating(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		max  uint32
		want error
	}{
		{"bad version", frameBytes(t, 99, FramePing, 0, 0, nil), 64, ErrBadVersion},
		{"reserved nonzero", frameBytes(t, Version, FramePing, 1, 0, nil), 64, ErrReservedBits},
		{"length over max", frameBytes(t, Version, FramePing, 0, 0xFFFFFFFF, nil), 64, ErrFrameTooLarge},
		{"length over caller cap", frameBytes(t, Version, FramePing, 0, 65, nil), 64, ErrFrameTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Only the header is present. An oversized length must be rejected
			// without trying to read or allocate the declared payload.
			_, err := ReadFrame(bytes.NewReader(tc.raw[:FrameHeaderLen]), tc.max)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	if _, err := ReadFrame(bytes.NewReader([]byte{1, 2, 3}), 64); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated header err = %v, want unexpected EOF", err)
	}
	truncatedPayload := frameBytes(t, Version, FramePing, 0, 4, []byte{1, 2})
	if _, err := ReadFrame(bytes.NewReader(truncatedPayload), 64); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated payload err = %v, want unexpected EOF", err)
	}
}

func TestAllowListsCodec(t *testing.T) {
	tcp := []uint16{22, 8080, 3306, 25565}
	udp := []uint16{9000}
	payload, err := EncodeAllowLists(tcp, udp)
	if err != nil {
		t.Fatal(err)
	}
	gotTCP, gotUDP, err := DecodeAllowLists(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotTCP) != len(tcp) || len(gotUDP) != len(udp) {
		t.Fatalf("decoded lengths %d/%d", len(gotTCP), len(gotUDP))
	}
	for i := range tcp {
		if gotTCP[i] != tcp[i] {
			t.Fatalf("tcp[%d] = %d, want %d", i, gotTCP[i], tcp[i])
		}
	}
	for i := range udp {
		if gotUDP[i] != udp[i] {
			t.Fatalf("udp[%d] = %d, want %d", i, gotUDP[i], udp[i])
		}
	}

	emptyPayload, err := EncodeAllowLists(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotTCP, gotUDP, err = DecodeAllowLists(emptyPayload)
	if err != nil || len(gotTCP) != 0 || len(gotUDP) != 0 {
		t.Fatalf("empty allow lists decode = %v %v %v", gotTCP, gotUDP, err)
	}

	if _, err := EncodeAllowLists([]uint16{0}, nil); err == nil {
		t.Fatal("EncodeAllowLists accepted port 0")
	}
	if _, err := EncodeAllowLists(make([]uint16, MaxPortsPerList+1), nil); err == nil {
		t.Fatal("EncodeAllowLists accepted too many ports")
	}
	// Maximum allowed size must fit in one control frame.
	big := make([]uint16, MaxPortsPerList)
	for i := range big {
		big[i] = uint16(i + 1)
	}
	bigPayload, err := EncodeAllowLists(big, big)
	if err != nil {
		t.Fatalf("max allow lists: %v", err)
	}
	if len(bigPayload) > MaxFramePayload {
		t.Fatalf("max allow lists payload %d exceeds frame limit %d", len(bigPayload), MaxFramePayload)
	}

	malformed := [][]byte{
		{},
		{0},
		{0, 1},                   // claims one TCP port, none follows
		{0, 0, 0, 1},             // claims one UDP port, none follows
		{0, 0, 0, 0, 1},          // trailing byte
		{0, 1, 0, 0, 0, 0},       // port 0 in list
		{0x04, 0x01, 0, 0, 0, 0}, // count > MaxPortsPerList
		{0, 0, 0, 0x04, 0x01},    // udp count > limit
	}
	for i, payload := range malformed {
		if _, _, err := DecodeAllowLists(payload); err == nil {
			t.Errorf("malformed payload %d (%x) accepted", i, payload)
		}
	}
}

func TestErrorAndTCPPortCodecs(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteError(&buf, ErrCodeForbidden); err != nil {
		t.Fatal(err)
	}
	frame, err := ReadFrame(&buf, MaxStreamPayload)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Type != FrameError {
		t.Fatalf("type = %d, want Error", frame.Type)
	}
	code, err := DecodeError(frame.Payload)
	if err != nil || code != ErrCodeForbidden {
		t.Fatalf("code = %v, err = %v", code, err)
	}
	for _, c := range []ErrorCode{ErrCodeBadVersion, ErrCodeAuthFailed, ErrCodeMalformed, ErrCodeForbidden, ErrCodeDialFailed, ErrCodeLimitExceeded, ErrCodeUnsupported, ErrCodeInternal} {
		if c.String() == "" || strings.Contains(c.String(), "unknown error code") {
			t.Errorf("error code %d has no description", c)
		}
	}
	if ErrorCode(999).String() == "" {
		t.Fatal("unknown error code has empty String")
	}
	if _, err := DecodeError([]byte{1}); err == nil {
		t.Fatal("DecodeError accepted short payload")
	}

	for _, port := range []uint16{1, 22, 65535} {
		payload := EncodeTCPPort(port)
		if len(payload) != 2 || binary.BigEndian.Uint16(payload) != port {
			t.Fatalf("EncodeTCPPort(%d) = %x", port, payload)
		}
		got, err := DecodeTCPPort(payload)
		if err != nil || got != port {
			t.Fatalf("DecodeTCPPort(%d) = %d, %v", port, got, err)
		}
	}
	if _, err := DecodeTCPPort([]byte{0, 0}); err == nil {
		t.Fatal("DecodeTCPPort accepted port 0")
	}
	if _, err := DecodeTCPPort([]byte{1}); err == nil {
		t.Fatal("DecodeTCPPort accepted wrong length")
	}
}

func TestDatagramCodec(t *testing.T) {
	payload := []byte("datagram payload")
	raw := EncodeDatagram(9000, 0xDEADBEEF, payload)
	if len(raw) != DatagramHeaderLen+len(payload) {
		t.Fatalf("datagram length = %d", len(raw))
	}
	port, id, got, err := DecodeDatagram(raw)
	if err != nil || port != 9000 || id != 0xDEADBEEF || !bytes.Equal(got, payload) {
		t.Fatalf("DecodeDatagram = %d %x %q %v", port, id, got, err)
	}
	if len(got) != len(payload) {
		t.Fatalf("payload length changed by truncation")
	}

	// Empty payload preserves datagram boundary/header only.
	empty := EncodeDatagram(1, 0, nil)
	port, id, got, err = DecodeDatagram(empty)
	if err != nil || port != 1 || id != 0 || len(got) != 0 {
		t.Fatalf("empty datagram decode = %d %d %v %v", port, id, got, err)
	}

	bad := [][]byte{
		{1, 1, 0, 80, 0, 0, 0}, // too short
		{2, 1, 0, 80, 0, 0, 0, 1},
		{1, 2, 0, 80, 0, 0, 0, 1},
		{1, 1, 0, 0, 0, 0, 0, 1}, // port 0
	}
	for i, raw := range bad {
		if _, _, _, err := DecodeDatagram(raw); err == nil {
			t.Errorf("malformed datagram %d accepted", i)
		}
	}
}
