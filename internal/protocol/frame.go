// Package protocol defines the framed control messages and QUIC datagram
// format used between tunnel-client and tunnel-server.
//
// # Protocol version 1
//
// Frame format (all integers are unsigned big-endian / network byte order):
//
//	offset  size  field
//	0       1     version (must be 1)
//	1       1     type
//	2       2     reserved (must be 0)
//	4       4     payload length
//	8       N     payload
//
// Frames are limited to MaxFramePayload bytes. Readers check the version,
// reserved field, and declared length before allocating the payload buffer.
//
// Frame types:
//
//	1 Auth      client -> server on the first bidirectional control stream.
//	            Payload: 32-byte raw shared key.
//	2 AuthOK    server -> client. Payload:
//	              uint16 tcp_count, tcp_count * uint16 tcp_port,
//	              uint16 udp_count, udp_count * uint16 udp_port.
//	3 Error     either direction. Payload: uint16 error code.
//	4 TCPOpen   client -> server on a per-connection stream. Payload: uint16 target port.
//	5 TCPOK     server -> client on the same stream. Payload: empty.
//	6 Ping      client -> server on the control stream. Payload: empty.
//	7 Pong      server -> client on the control stream. Payload: empty.
//	8 UDPStream client -> server on the datagram carrier stream of a TCP
//	            transport tunnel. Payload: empty.
//	9 Datagram  either direction on the datagram carrier stream. Payload:
//	            the same 8-byte datagram header plus UDP payload used by QUIC
//	            datagrams, framed instead of carried in QUIC Datagram frames.
//
// After TCPOK the stream carries raw TCP payload bytes bidirectionally.
// FrameUDPStream and FrameDatagram are only used by the TCP/TLS transport;
// QUIC tunnels carry UDP in native QUIC Datagram frames.
//
// Datagram format (used only for UDP forwarding):
//
//	offset  size  field
//	0       1     version (must be 1)
//	1       1     type (1 = data)
//	2       2     target port (1..65535)
//	4       4     session ID
//	8       N     UDP payload (datagram boundary preserved by QUIC)
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// Version is the wire protocol version implemented by this build.
	Version uint8 = 1

	// FrameHeaderLen is the size of the fixed frame header.
	FrameHeaderLen = 8

	// MaxFramePayload is the maximum accepted frame payload (control frames).
	MaxFramePayload = 8192

	// MaxStreamPayload is the maximum accepted payload for per-stream
	// handshake frames (TCPOpen, TCPOK, Error).
	MaxStreamPayload = 64

	// MaxPortsPerList bounds the allow-list size in each protocol so that an
	// AuthOK frame always fits in MaxFramePayload.
	MaxPortsPerList = 1024

	// MaxDatagramPayload is the maximum payload of one UDP datagram frame,
	// including the 8-byte datagram header.
	MaxDatagramPayload = DatagramHeaderLen + MaxUDPPayload
)

// Frame types.
const (
	FrameAuth      uint8 = 1
	FrameAuthOK    uint8 = 2
	FrameError     uint8 = 3
	FrameTCPOpen   uint8 = 4
	FrameTCPOK     uint8 = 5
	FramePing      uint8 = 6
	FramePong      uint8 = 7
	FrameUDPStream uint8 = 8
	FrameDatagram  uint8 = 9
)

// ErrorCode is the numeric error code carried by a FrameError payload.
type ErrorCode uint16

const (
	ErrCodeBadVersion    ErrorCode = 1
	ErrCodeAuthFailed    ErrorCode = 2
	ErrCodeMalformed     ErrorCode = 3
	ErrCodeForbidden     ErrorCode = 4
	ErrCodeDialFailed    ErrorCode = 5
	ErrCodeLimitExceeded ErrorCode = 6
	ErrCodeUnsupported   ErrorCode = 7
	ErrCodeInternal      ErrorCode = 8
)

// String returns a human readable description of the error code.
func (c ErrorCode) String() string {
	switch c {
	case ErrCodeBadVersion:
		return "bad protocol version"
	case ErrCodeAuthFailed:
		return "authentication failed"
	case ErrCodeMalformed:
		return "malformed request"
	case ErrCodeForbidden:
		return "port not allowed"
	case ErrCodeDialFailed:
		return "target unreachable"
	case ErrCodeLimitExceeded:
		return "tunnel limit exceeded"
	case ErrCodeUnsupported:
		return "unsupported operation"
	case ErrCodeInternal:
		return "internal server error"
	default:
		return fmt.Sprintf("unknown error code %d", uint16(c))
	}
}

// Protocol-level framing errors.
var (
	ErrBadVersion        = errors.New("unsupported protocol version")
	ErrReservedBits      = errors.New("reserved header field is not zero")
	ErrFrameTooLarge     = errors.New("frame payload exceeds maximum length")
	ErrMalformedFrame    = errors.New("malformed frame")
	ErrMalformedDatagram = errors.New("malformed datagram")
)

// Frame is a decoded protocol frame.
type Frame struct {
	Version uint8
	Type    uint8
	Payload []byte
}

// ReadFrame reads one frame from r. maxPayload is the maximum payload size
// accepted for this call site. The payload length is validated before any
// allocation, and the fixed header is read with io.ReadFull.
func ReadFrame(r io.Reader, maxPayload uint32) (Frame, error) {
	var hdr [FrameHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, fmt.Errorf("read frame header: %w", err)
	}
	f := Frame{
		Version: hdr[0],
		Type:    hdr[1],
	}
	reserved := binary.BigEndian.Uint16(hdr[2:4])
	length := binary.BigEndian.Uint32(hdr[4:8])
	if f.Version != Version {
		return Frame{}, ErrBadVersion
	}
	if reserved != 0 {
		return Frame{}, ErrReservedBits
	}
	if length > maxPayload {
		return Frame{}, ErrFrameTooLarge
	}
	if length > 0 {
		payload := make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, fmt.Errorf("read frame payload: %w", err)
		}
		f.Payload = payload
	}
	return f, nil
}

// WriteFrame writes a frame with the current protocol version, limiting the
// payload to MaxFramePayload. Use WriteFrameLimit for frames whose call site
// allows a larger payload, such as UDP datagram frames over the TCP transport.
func WriteFrame(w io.Writer, typ uint8, payload []byte) error {
	return WriteFrameLimit(w, typ, payload, MaxFramePayload)
}

// WriteFrameLimit writes a frame with the current protocol version after
// checking that the payload does not exceed maxPayload.
func WriteFrameLimit(w io.Writer, typ uint8, payload []byte, maxPayload uint32) error {
	if len(payload) > int(maxPayload) {
		return fmt.Errorf("frame payload too large: %d", len(payload))
	}
	var hdr [FrameHeaderLen]byte
	hdr[0] = Version
	hdr[1] = typ
	// hdr[2:4] reserved = 0
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	if err := writeFull(w, hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if err := writeFull(w, payload); err != nil {
			return err
		}
	}
	return nil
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

// WriteError writes a FrameError with the given error code.
func WriteError(w io.Writer, code ErrorCode) error {
	var payload [2]byte
	binary.BigEndian.PutUint16(payload[:], uint16(code))
	return WriteFrame(w, FrameError, payload[:])
}

// DecodeError validates and decodes a FrameError payload.
func DecodeError(payload []byte) (ErrorCode, error) {
	if len(payload) != 2 {
		return 0, fmt.Errorf("%w: error frame payload must be 2 bytes", ErrMalformedFrame)
	}
	return ErrorCode(binary.BigEndian.Uint16(payload)), nil
}

// EncodeAllowLists encodes the server's TCP and UDP port allow-lists for a
// FrameAuthOK payload. Each list is at most MaxPortsPerList entries and every
// port must be in 1..65535.
func EncodeAllowLists(tcpPorts, udpPorts []uint16) ([]byte, error) {
	if len(tcpPorts) > MaxPortsPerList || len(udpPorts) > MaxPortsPerList {
		return nil, errors.New("allow-list exceeds protocol limit")
	}
	for _, p := range tcpPorts {
		if p == 0 {
			return nil, errors.New("allow-list contains port 0")
		}
	}
	for _, p := range udpPorts {
		if p == 0 {
			return nil, errors.New("allow-list contains port 0")
		}
	}
	size := 2 + 2*len(tcpPorts) + 2 + 2*len(udpPorts)
	if size > MaxFramePayload {
		return nil, errors.New("allow-list payload exceeds frame limit")
	}
	buf := make([]byte, size)
	off := 0
	binary.BigEndian.PutUint16(buf[off:], uint16(len(tcpPorts)))
	off += 2
	for _, p := range tcpPorts {
		binary.BigEndian.PutUint16(buf[off:], p)
		off += 2
	}
	binary.BigEndian.PutUint16(buf[off:], uint16(len(udpPorts)))
	off += 2
	for _, p := range udpPorts {
		binary.BigEndian.PutUint16(buf[off:], p)
		off += 2
	}
	return buf, nil
}

// DecodeAllowLists decodes and validates a FrameAuthOK payload. Bounds are
// checked before allocating the returned slices.
func DecodeAllowLists(payload []byte) (tcpPorts, udpPorts []uint16, err error) {
	off := 0
	readList := func() ([]uint16, error) {
		if len(payload)-off < 2 {
			return nil, fmt.Errorf("%w: truncated allow-list", ErrMalformedFrame)
		}
		count := int(binary.BigEndian.Uint16(payload[off:]))
		off += 2
		if count > MaxPortsPerList {
			return nil, fmt.Errorf("%w: allow-list too long", ErrMalformedFrame)
		}
		if count*2 > len(payload)-off {
			return nil, fmt.Errorf("%w: truncated allow-list", ErrMalformedFrame)
		}
		ports := make([]uint16, count)
		for i := range count {
			p := binary.BigEndian.Uint16(payload[off:])
			off += 2
			if p == 0 {
				return nil, fmt.Errorf("%w: port 0 in allow-list", ErrMalformedFrame)
			}
			ports[i] = p
		}
		return ports, nil
	}
	if tcpPorts, err = readList(); err != nil {
		return nil, nil, err
	}
	if udpPorts, err = readList(); err != nil {
		return nil, nil, err
	}
	if off != len(payload) {
		return nil, nil, fmt.Errorf("%w: trailing bytes in allow-list", ErrMalformedFrame)
	}
	return tcpPorts, udpPorts, nil
}

// EncodeTCPPort returns the two-byte network-order payload for FrameTCPOpen.
func EncodeTCPPort(port uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, port)
	return b
}

// DecodeTCPPort validates and decodes a FrameTCPOpen payload.
func DecodeTCPPort(payload []byte) (uint16, error) {
	if len(payload) != 2 {
		return 0, fmt.Errorf("%w: TCPOpen payload must be 2 bytes", ErrMalformedFrame)
	}
	port := binary.BigEndian.Uint16(payload)
	if port == 0 {
		return 0, fmt.Errorf("%w: target port 0", ErrMalformedFrame)
	}
	return port, nil
}
