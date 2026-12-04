package tlsfrag

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// TLS record and handshake constants.
const (
	RecordTypeHandshake      = 0x16
	HandshakeTypeClientHello = 0x01
	ExtensionServerName      = 0x0000
	recordHeaderLen          = 5
	handshakeHeaderLen       = 4
)

// ErrNotClientHello is returned when the buffer does not contain a TLS ClientHello.
var ErrNotClientHello = errors.New("tlsfrag: buffer is not a TLS ClientHello")

// ClientHello is a parsed TLS ClientHello carried inside a single TLS record.
type ClientHello struct {
	// Record holds the raw TLS record bytes (5 byte header + payload).
	Record []byte
	// Version is the TLS version advertised in the record header.
	Version uint16
	// Hostname is the server name from the SNI extension.
	Hostname string
	// HostnameOffset is the absolute offset of the hostname bytes inside Record.
	HostnameOffset int
	// HostnameLen is the length of the hostname bytes.
	HostnameLen int
}

// ParseClientHello parses a single TLS record and extracts its SNI hostname.
func ParseClientHello(buf []byte) (*ClientHello, error) {
	if len(buf) < recordHeaderLen {
		return nil, fmt.Errorf("%w: too short", ErrNotClientHello)
	}
	if buf[0] != RecordTypeHandshake {
		return nil, fmt.Errorf("%w: record type 0x%02x", ErrNotClientHello, buf[0])
	}
	version := binary.BigEndian.Uint16(buf[1:3])
	length := int(binary.BigEndian.Uint16(buf[3:5]))
	if len(buf) < recordHeaderLen+length {
		return nil, fmt.Errorf("%w: truncated record", ErrNotClientHello)
	}
	payload := buf[recordHeaderLen : recordHeaderLen+length]
	if len(payload) < handshakeHeaderLen {
		return nil, fmt.Errorf("%w: short handshake", ErrNotClientHello)
	}
	if payload[0] != HandshakeTypeClientHello {
		return nil, fmt.Errorf("%w: handshake type 0x%02x", ErrNotClientHello, payload[0])
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if len(payload) < handshakeHeaderLen+hsLen {
		return nil, fmt.Errorf("%w: truncated handshake", ErrNotClientHello)
	}
	body := payload[handshakeHeaderLen : handshakeHeaderLen+hsLen]

	host, hostOff, hostLen, err := findSNI(body)
	if err != nil {
		return nil, err
	}
	return &ClientHello{
		Record:        buf[:recordHeaderLen+length],
		Version:       version,
		Hostname:      host,
		HostnameOffset: recordHeaderLen + handshakeHeaderLen + hostOff,
		HostnameLen:   hostLen,
	}, nil
}

// findSNI walks the ClientHello body and returns the SNI hostname plus its
// offset/length relative to the start of the body.
func findSNI(body []byte) (host string, off int, length int, err error) {
	p := 0
	need := func(n int) bool { return p+n <= len(body) }

	// legacy_version(2) random(32)
	if !need(34) {
		return "", 0, 0, fmt.Errorf("%w: truncated client random", ErrNotClientHello)
	}
	p += 34

	// legacy_session_id
	if !need(1) {
		return "", 0, 0, fmt.Errorf("%w: truncated session id", ErrNotClientHello)
	}
	sidLen := int(body[p])
	p++
	if !need(sidLen) {
		return "", 0, 0, fmt.Errorf("%w: truncated session id", ErrNotClientHello)
	}
	p += sidLen

	// cipher_suites
	if !need(2) {
		return "", 0, 0, fmt.Errorf("%w: truncated cipher suites", ErrNotClientHello)
	}
	csLen := int(binary.BigEndian.Uint16(body[p : p+2]))
	p += 2
	if !need(csLen) {
		return "", 0, 0, fmt.Errorf("%w: truncated cipher suites", ErrNotClientHello)
	}
	p += csLen

	// legacy_compression_methods
	if !need(1) {
		return "", 0, 0, fmt.Errorf("%w: truncated compression methods", ErrNotClientHello)
	}
	compLen := int(body[p])
	p++
	if !need(compLen) {
		return "", 0, 0, fmt.Errorf("%w: truncated compression methods", ErrNotClientHello)
	}
	p += compLen

	// extensions
	if !need(2) {
		return "", 0, 0, fmt.Errorf("%w: no extensions block", ErrNotClientHello)
	}
	extLen := int(binary.BigEndian.Uint16(body[p : p+2]))
	p += 2
	if !need(extLen) {
		return "", 0, 0, fmt.Errorf("%w: truncated extensions", ErrNotClientHello)
	}
	extEnd := p + extLen

	for p+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[p : p+2])
		extDataLen := int(binary.BigEndian.Uint16(body[p+2 : p+4]))
		p += 4
		if p+extDataLen > extEnd {
			return "", 0, 0, fmt.Errorf("%w: truncated extension", ErrNotClientHello)
		}
		if extType == ExtensionServerName {
			h, o, l, err := parseServerNameList(body[p : p+extDataLen])
			if err != nil {
				return "", 0, 0, err
			}
			return h, p + o, l, nil
		}
		p += extDataLen
	}
	return "", 0, 0, fmt.Errorf("%w: no SNI extension", ErrNotClientHello)
}

// parseServerNameList parses a server_name_list extension body.
func parseServerNameList(data []byte) (host string, off int, length int, err error) {
	if len(data) < 2 {
		return "", 0, 0, fmt.Errorf("%w: short server name list", ErrNotClientHello)
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	p := 2
	end := 2 + listLen
	if end > len(data) {
		return "", 0, 0, fmt.Errorf("%w: malformed server name list", ErrNotClientHello)
	}
	for p+3 <= end {
		nameType := data[p]
		nameLen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
		p += 3
		if p+nameLen > end {
			return "", 0, 0, fmt.Errorf("%w: malformed server name entry", ErrNotClientHello)
		}
		if nameType == 0 { // host_name
			return string(data[p : p+nameLen]), p, nameLen, nil
		}
		p += nameLen
	}
	return "", 0, 0, fmt.Errorf("%w: no host_name entry", ErrNotClientHello)
}

// Fragment splits the ClientHello record into the given number of TLS records.
//
// RFC 8446 section 5.1 explicitly allows a handshake message to be fragmented
// across multiple records, so servers accept this transparently. The split
// points are chosen so that the SNI hostname itself is cut in half: a DPI that
// only inspects the first record sees a truncated (and therefore useless)
// domain name, while a fully reassembling middlebox still sees valid TLS.
func (h *ClientHello) Fragment(parts int) ([]byte, error) {
	if parts < 2 {
		return nil, errors.New("tlsfrag: parts must be >= 2")
	}
	payload := h.Record[recordHeaderLen:]
	if len(payload) == 0 {
		return nil, errors.New("tlsfrag: empty record payload")
	}

	// Absolute offsets inside Record where the payload is cut.
	cuts := splitPoints(len(payload), parts, h.HostnameOffset-recordHeaderLen, h.HostnameLen)

	out := make([]byte, 0, len(h.Record)+recordHeaderLen*(parts-1))
	prev := 0
	for _, c := range cuts {
		out = append(out, makeRecord(h.Version, payload[prev:c])...)
		prev = c
	}
	out = append(out, makeRecord(h.Version, payload[prev:])...)
	return out, nil
}

// splitPoints computes cut offsets inside a payload of the given size.
//
// The first cut is placed inside the hostname so the SNI value is split across
// two records. Remaining cuts are distributed evenly over the rest of the
// payload.
func splitPoints(payloadLen, parts, hostOff, hostLen int) []int {
	n := parts - 1
	if n < 1 {
		return nil
	}
	cuts := make([]int, 0, n)

	// Prefer cutting the hostname in the middle.
	first := hostOff + hostLen/2
	if hostLen < 2 || first <= 0 || first >= payloadLen {
		first = payloadLen / 2
	}
	if first <= 0 {
		first = 1
	}
	cuts = append(cuts, first)

	// Distribute the remaining cuts over the payload, skipping the first one.
	step := payloadLen / (n + 1)
	for i := 1; i < n; i++ {
		c := step * (i + 1)
		if c <= 0 || c >= payloadLen {
			continue
		}
		if c == first {
			c++
		}
		if c >= payloadLen {
			continue
		}
		cuts = append(cuts, c)
	}
	sortInts(cuts)
	return cuts
}

// makeRecord wraps a payload chunk into a TLS handshake record.
func makeRecord(version uint16, payload []byte) []byte {
	if len(payload) > 0xffff {
		// A single record cannot exceed 2^16-1 bytes; the caller splits the
		// payload into several records so this should not happen.
		payload = payload[:0xffff]
	}
	out := make([]byte, recordHeaderLen+len(payload))
	out[0] = RecordTypeHandshake
	binary.BigEndian.PutUint16(out[1:3], version)
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[recordHeaderLen:], payload)
	return out
}

// sortInts sorts a small slice of ints in place (insertion sort).
func sortInts(a []int) {
	for i := 1; i < len(a); i++ {
		v := a[i]
		j := i - 1
		for j >= 0 && a[j] > v {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = v
	}
}
