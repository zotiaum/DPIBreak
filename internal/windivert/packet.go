//go:build windows

package windivert

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrShortPacket is returned when a captured packet is too small to parse.
var ErrShortPacket = errors.New("windivert: packet too short")

// Link layer type constants.
const (
	EthernetTypeIPv4 = 0x0800
	EthernetTypeIPv6 = 0x86DD
	EthernetTypeVLAN = 0x8100
)

// Packet is a parsed Ethernet frame carrying IPv4/TCP or IPv4/UDP.
type Packet struct {
	Raw []byte

	// Ethernet offsets.
	EthLen int

	// IPv4 fields.
	IPProto  byte
	SrcIP    [4]byte
	DstIP    [4]byte
	IPHeader int

	// Transport fields.
	TCPPorts   bool
	SrcPort    uint16
	DstPort    uint16
	Seq        uint32
	Ack        uint32
	Flags      byte
	PayloadOff int
	PayloadLen int
}

// Parse decodes an Ethernet frame.
func Parse(raw []byte) (*Packet, error) {
	if len(raw) < 14 {
		return nil, fmt.Errorf("%w: %d bytes", ErrShortPacket, len(raw))
	}
	p := &Packet{Raw: raw, EthLen: 14}
	ethType := binary.BigEndian.Uint16(raw[12:14])
	off := 14
	for ethType == EthernetTypeVLAN {
		if len(raw) < off+4 {
			return nil, fmt.Errorf("%w: vlan", ErrShortPacket)
		}
		ethType = binary.BigEndian.Uint16(raw[off+2 : off+4])
		off += 4
	}
	p.EthLen = off
	if ethType != EthernetTypeIPv4 {
		return nil, fmt.Errorf("windivert: unsupported ethertype 0x%04x", ethType)
	}
	if len(raw) < off+20 {
		return nil, fmt.Errorf("%w: ipv4 header", ErrShortPacket)
	}
	ihl := int(raw[off]&0x0f) * 4
	if ihl < 20 || len(raw) < off+ihl {
		return nil, fmt.Errorf("%w: ipv4 options", ErrShortPacket)
	}
	p.IPHeader = off
	p.IPProto = raw[off+9]
	copy(p.SrcIP[:], raw[off+12:off+16])
	copy(p.DstIP[:], raw[off+16:off+20])

	tp := off + ihl
	switch p.IPProto {
	case 6: // TCP
		if len(raw) < tp+20 {
			return nil, fmt.Errorf("%w: tcp header", ErrShortPacket)
		}
		p.TCPPorts = true
		p.SrcPort = binary.BigEndian.Uint16(raw[tp : tp+2])
		p.DstPort = binary.BigEndian.Uint16(raw[tp+2 : tp+4])
		p.Seq = binary.BigEndian.Uint32(raw[tp+4 : tp+8])
		p.Ack = binary.BigEndian.Uint32(raw[tp+8 : tp+12])
		dataOff := int(raw[tp+12]>>4) * 4
		if dataOff < 20 || len(raw) < tp+dataOff {
			return nil, fmt.Errorf("%w: tcp options", ErrShortPacket)
		}
		p.Flags = raw[tp+13]
		p.PayloadOff = tp + dataOff
		totalLen := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		if totalLen > 0 && off+totalLen <= len(raw) {
			p.PayloadLen = off + totalLen - p.PayloadOff
		} else {
			p.PayloadLen = len(raw) - p.PayloadOff
		}
		if p.PayloadLen < 0 {
			p.PayloadLen = 0
		}
	case 17: // UDP
		if len(raw) < tp+8 {
			return nil, fmt.Errorf("%w: udp header", ErrShortPacket)
		}
		p.TCPPorts = true
		p.SrcPort = binary.BigEndian.Uint16(raw[tp : tp+2])
		p.DstPort = binary.BigEndian.Uint16(raw[tp+2 : tp+4])
		p.PayloadOff = tp + 8
		p.PayloadLen = len(raw) - p.PayloadOff
	}
	return p, nil
}

// Payload returns the transport payload bytes.
func (p *Packet) Payload() []byte {
	if p.PayloadLen <= 0 || p.PayloadOff >= len(p.Raw) {
		return nil
	}
	end := p.PayloadOff + p.PayloadLen
	if end > len(p.Raw) {
		end = len(p.Raw)
	}
	return p.Raw[p.PayloadOff:end]
}

// IsTCPFlag reports whether a TCP flag byte is set.
func IsTCPFlag(flags, mask byte) bool { return flags&mask != 0 }

// TCP flag bits.
const (
	TCPFlagFIN = 0x01
	TCPFlagSYN = 0x02
	TCPFlagRST = 0x04
	TCPFlagPSH = 0x08
	TCPFlagACK = 0x10
)

// checksum32 computes the 32 bit one's complement sum of the given data.
func checksum32(data []byte) uint32 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	return sum
}

// foldSum folds the carries of a 32 bit sum back into 16 bits.
func foldSum(sum uint32) uint32 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return sum
}

// checksum16 computes the one's complement checksum used by IPv4 and TCP.
func checksum16(data []byte) uint16 {
	return ^uint16(foldSum(checksum32(data)))
}

// ipPair reads the source and destination addresses straight from the frame,
// so that a rewritten address is used for the checksum.
func ipPair(raw []byte, ipHeader int) ([4]byte, [4]byte) {
	var src, dst [4]byte
	copy(src[:], raw[ipHeader+12:ipHeader+16])
	copy(dst[:], raw[ipHeader+16:ipHeader+20])
	return src, dst
}

// PseudoHeader builds the IPv4 pseudo header for TCP/UDP checksums.
func PseudoHeader(src, dst [4]byte, proto byte, length int) []byte {
	ph := make([]byte, 12)
	copy(ph[0:4], src[:])
	copy(ph[4:8], dst[:])
	ph[9] = proto
	binary.BigEndian.PutUint16(ph[10:12], uint16(length))
	return ph
}

// FixIPv4Checksum recomputes the IPv4 header checksum in place.
func FixIPv4Checksum(raw []byte, ipHeader int) {
	ihl := int(raw[ipHeader]&0x0f) * 4
	hdr := raw[ipHeader : ipHeader+ihl]
	hdr[10] = 0
	hdr[11] = 0
	cs := checksum16(hdr)
	binary.BigEndian.PutUint16(hdr[10:12], cs)
}

// FixTCPChecksum recomputes the TCP checksum in place.
func FixTCPChecksum(raw []byte, p *Packet) {
	tcpOff := p.IPHeader + int(raw[p.IPHeader]&0x0f)*4
	tcpLen := len(raw) - tcpOff
	// The checksum field itself must be zero while the sum is computed.
	binary.BigEndian.PutUint16(raw[tcpOff+16:tcpOff+18], 0)
	src, dst := ipPair(raw, p.IPHeader)
	ph := PseudoHeader(src, dst, 6, tcpLen)
	sum := foldSum(checksum32(ph) + checksum32(raw[tcpOff:]))
	binary.BigEndian.PutUint16(raw[tcpOff+16:tcpOff+18], ^uint16(sum))
}

// FixUDPChecksum recomputes the UDP checksum in place.
func FixUDPChecksum(raw []byte, p *Packet) {
	udpOff := p.IPHeader + int(raw[p.IPHeader]&0x0f)*4
	udpLen := len(raw) - udpOff
	binary.BigEndian.PutUint16(raw[udpOff+6:udpOff+8], 0)
	src, dst := ipPair(raw, p.IPHeader)
	ph := PseudoHeader(src, dst, 17, udpLen)
	sum := foldSum(checksum32(ph) + checksum32(raw[udpOff:]))
	cs := ^uint16(sum)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(raw[udpOff+6:udpOff+8], cs)
}
