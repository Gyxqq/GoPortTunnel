package protocol

import (
	"encoding/binary"
	"fmt"
)

const (
	// DatagramVersion is the datagram header version.
	DatagramVersion uint8 = 1
	// DatagramTypeData is the only datagram type in protocol version 1.
	DatagramTypeData uint8 = 1
	// DatagramHeaderLen is the fixed datagram header size.
	DatagramHeaderLen = 8
	// MaxUDPPayload is the largest UDP payload a listener can receive. QUIC
	// datagram limits are usually much smaller; packets that do not fit are
	// dropped without truncation.
	MaxUDPPayload = 65535
)

// PutDatagramHeader writes the 8-byte datagram header into buf[:8].
// buf must be at least DatagramHeaderLen bytes long.
func PutDatagramHeader(buf []byte, targetPort uint16, sessionID uint32) {
	buf[0] = DatagramVersion
	buf[1] = DatagramTypeData
	binary.BigEndian.PutUint16(buf[2:4], targetPort)
	binary.BigEndian.PutUint32(buf[4:8], sessionID)
}

// DecodeDatagram validates a received QUIC datagram and returns its header
// fields and payload slice. The payload aliases raw.
func DecodeDatagram(raw []byte) (targetPort uint16, sessionID uint32, payload []byte, err error) {
	if len(raw) < DatagramHeaderLen {
		return 0, 0, nil, fmt.Errorf("%w: datagram shorter than header", ErrMalformedDatagram)
	}
	if raw[0] != DatagramVersion {
		return 0, 0, nil, fmt.Errorf("%w: unsupported datagram version %d", ErrMalformedDatagram, raw[0])
	}
	if raw[1] != DatagramTypeData {
		return 0, 0, nil, fmt.Errorf("%w: unsupported datagram type %d", ErrMalformedDatagram, raw[1])
	}
	targetPort = binary.BigEndian.Uint16(raw[2:4])
	if targetPort == 0 {
		return 0, 0, nil, fmt.Errorf("%w: target port 0", ErrMalformedDatagram)
	}
	sessionID = binary.BigEndian.Uint32(raw[4:8])
	return targetPort, sessionID, raw[DatagramHeaderLen:], nil
}

// EncodeDatagram builds a complete datagram in a newly allocated slice.
// Production paths use PutDatagramHeader into a reusable buffer instead.
func EncodeDatagram(targetPort uint16, sessionID uint32, payload []byte) []byte {
	buf := make([]byte, DatagramHeaderLen+len(payload))
	PutDatagramHeader(buf[:DatagramHeaderLen], targetPort, sessionID)
	copy(buf[DatagramHeaderLen:], payload)
	return buf
}
