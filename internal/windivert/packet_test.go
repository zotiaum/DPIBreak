//go:build windows

package windivert

import (
	"encoding/binary"
	"testing"
)

// buildIPv4TCP assembles an Ethernet/IPv4/TCP frame with the given payload.
func buildIPv4TCP(src, dst [4]byte, sport, dport uint16, seq uint32, payload []byte) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], EthernetTypeIPv4)

	tcpLen := 20 + len(payload)
	ipLen := 20
	total := ipLen + tcpLen

	ip := make([]byte, ipLen)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	binary.BigEndian.PutUint16(ip[4:6], 0x1234)
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], 0)
	tcp[12] = 5 << 4
	tcp[13] = TCPFlagPSH | TCPFlagACK

	frame := append(append(append([]byte{}, eth...), ip...), tcp...)
	frame = append(frame, payload...)

	p := &Packet{IPHeader: 14, SrcIP: src, DstIP: dst}
	FixIPv4Checksum(frame, p.IPHeader)
	FixTCPChecksum(frame, p)
	return frame
}

func TestParseIPv4TCP(t *testing.T) {
	payload := []byte("hello world")
	frame := buildIPv4TCP([4]byte{10, 0, 0, 1}, [4]byte{93, 184, 216, 34}, 1234, 443, 99, payload)

	p, err := Parse(frame)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.IPProto != 6 {
		t.Fatalf("protocol = %d, want 6", p.IPProto)
	}
	if p.SrcPort != 1234 || p.DstPort != 443 {
		t.Fatalf("ports = %d/%d, want 1234/443", p.SrcPort, p.DstPort)
	}
	if p.Seq != 99 {
		t.Fatalf("seq = %d, want 99", p.Seq)
	}
	if string(p.Payload()) != string(payload) {
		t.Fatalf("payload = %q, want %q", p.Payload(), payload)
	}
	if p.DstIP != [4]byte{93, 184, 216, 34} {
		t.Fatalf("dst = %v", p.DstIP)
	}
}

func TestParseRejectsShortPacket(t *testing.T) {
	if _, err := Parse([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected an error for a short packet")
	}
}

func TestFindClientHelloInStream(t *testing.T) {
	hello := buildHello("example.com")
	prefix := []byte{0x00, 0x01}
	stream := append(prefix, hello...)

	off, parsed, ok := findClientHello(stream)
	if !ok {
		t.Fatal("client hello not found")
	}
	if off != len(prefix) {
		t.Fatalf("offset = %d, want %d", off, len(prefix))
	}
	if parsed.Hostname != "example.com" {
		t.Fatalf("hostname = %q", parsed.Hostname)
	}
}

func TestTemplateBuildKeepsBytes(t *testing.T) {
	payload := []byte("payload bytes")
	frame := buildIPv4TCP([4]byte{10, 0, 0, 1}, [4]byte{1, 1, 1, 1}, 5000, 443, 1000, payload)

	p, err := Parse(frame)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tmpl := newTemplate(frame, p)

	out, err := tmpl.build(payload, 2000)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	built, err := Parse(out)
	if err != nil {
		t.Fatalf("Parse built: %v", err)
	}
	if built.Seq != 2000 {
		t.Fatalf("seq = %d, want 2000", built.Seq)
	}
	if string(built.Payload()) != string(payload) {
		t.Fatalf("payload = %q, want %q", built.Payload(), payload)
	}
	// The IPv4 total length must match the built frame.
	total := int(binary.BigEndian.Uint16(out[14+2 : 14+4]))
	if total != len(out)-14 {
		t.Fatalf("total length = %d, want %d", total, len(out)-14)
	}
}

func TestChecksumMatchesKernelStyle(t *testing.T) {
	// A TCP frame with a known payload must have a checksum that verifies
	// as zero over the whole segment, which is what a receiver checks.
	frame := buildIPv4TCP([4]byte{10, 0, 0, 1}, [4]byte{1, 1, 1, 1}, 5000, 443, 1, []byte("data"))
	p, err := Parse(frame)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tcpOff := p.IPHeader + int(frame[p.IPHeader]&0x0f)*4
	sum := foldSum(checksum32(PseudoHeader(p.SrcIP, p.DstIP, 6, len(frame)-tcpOff)) + checksum32(frame[tcpOff:]))
	if sum != 0xffff {
		t.Fatalf("checksum verification = %#x, want 0xffff", sum)
	}
}

// buildHello crafts a TLS ClientHello record for the given hostname.
func buildHello(host string) []byte {
	sni := []byte{0x00, 0x00, 0x00}
	sni = append(sni, byte(len(host)>>8), byte(len(host)))
	sni = append(sni, []byte(host)...)
	binary.BigEndian.PutUint16(sni[0:2], uint16(len(sni)-2))

	ext := []byte{0x00, 0x00, byte(len(sni)>>8), byte(len(sni))}
	ext = append(ext, sni...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)

	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	rec = append(rec, hs...)
	return rec
}
