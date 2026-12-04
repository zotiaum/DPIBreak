package tlsfrag

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildClientHello crafts a TLS ClientHello record with the given hostname.
func buildClientHello(host string) []byte {
	// SNI extension payload: list length + one host_name entry.
	sni := make([]byte, 0, len(host)+5)
	sni = append(sni, 0x00, 0x00) // placeholder for list length
	sni = append(sni, 0x00)       // name_type: host_name
	sni = append(sni, byte(len(host)>>8), byte(len(host)))
	sni = append(sni, []byte(host)...)
	binary.BigEndian.PutUint16(sni[0:2], uint16(len(sni)-2))

	ext := make([]byte, 0, len(sni)+4)
	ext = append(ext, 0x00, 0x00) // extension type: server_name
	ext = append(ext, byte(len(sni)>>8), byte(len(sni)))
	ext = append(ext, sni...)

	body := make([]byte, 0, 64+len(ext))
	body = append(body, 0x03, 0x03)          // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session id length
	body = append(body, 0x00, 0x02)          // cipher suites length
	body = append(body, 0x13, 0x01)          // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)          // compression methods
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	handshake := make([]byte, 0, len(body)+4)
	handshake = append(handshake, HandshakeTypeClientHello)
	handshake = append(handshake, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	handshake = append(handshake, body...)

	record := make([]byte, 0, len(handshake)+5)
	record = append(record, RecordTypeHandshake)
	record = append(record, 0x03, 0x01)
	record = append(record, byte(len(handshake)>>8), byte(len(handshake)))
	record = append(record, handshake...)
	return record
}

func TestParseClientHello(t *testing.T) {
	host := "discord.com"
	rec := buildClientHello(host)

	hello, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}
	if hello.Hostname != host {
		t.Fatalf("hostname = %q, want %q", hello.Hostname, host)
	}
	if hello.Version != 0x0301 {
		t.Fatalf("version = %#x, want 0x0301", hello.Version)
	}
	if hello.HostnameLen != len(host) {
		t.Fatalf("hostname length = %d, want %d", hello.HostnameLen, len(host))
	}
}

func TestParseClientHelloRejectsGarbage(t *testing.T) {
	cases := map[string][]byte{
		"too short":     {0x16, 0x03},
		"not handshake": {0x17, 0x03, 0x01, 0x00, 0x00},
		"not hello":     {0x16, 0x03, 0x01, 0x00, 0x02, 0x02, 0x00},
	}
	for name, buf := range cases {
		if _, err := ParseClientHello(buf); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestFragmentSplitsHostnameAcrossRecords(t *testing.T) {
	host := "discord.com"
	rec := buildClientHello(host)

	hello, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}

	out, err := hello.Fragment(4)
	if err != nil {
		t.Fatalf("Fragment: %v", err)
	}

	// The reassembled handshake bytes must be identical to the original:
	// only the record framing changes.
	records := splitRecords(t, out)
	if len(records) != 4 {
		t.Fatalf("record count = %d, want 4", len(records))
	}

	var reassembled []byte
	for _, r := range records {
		reassembled = append(reassembled, r[5:]...)
	}
	if !bytes.Equal(reassembled, rec[5:]) {
		t.Fatal("reassembled handshake differs from the original")
	}

	// The hostname must be split: no single record may contain it whole.
	hostBytes := []byte(host)
	for i, r := range records {
		if bytes.Contains(r, hostBytes) {
			t.Fatalf("record %d still contains the complete hostname", i)
		}
	}
	// But the hostname must still be recoverable from the concatenation.
	if !bytes.Contains(reassembled, hostBytes) {
		t.Fatal("hostname lost after fragmentation")
	}
}

// splitRecords splits a byte stream into TLS records.
func splitRecords(t *testing.T, buf []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(buf) >= 5 {
		l := int(binary.BigEndian.Uint16(buf[3:5]))
		if len(buf) < 5+l {
			t.Fatalf("truncated record")
		}
		out = append(out, buf[:5+l])
		buf = buf[5+l:]
	}
	return out
}

func TestFragmentRequiresTwoParts(t *testing.T) {
	rec := buildClientHello("example.com")
	hello, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}
	if _, err := hello.Fragment(1); err == nil {
		t.Fatal("expected an error for a single part")
	}
}

func TestFragmentTwoPartsKeepsHandshakeIntact(t *testing.T) {
	rec := buildClientHello("www.google.com")
	hello, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("ParseClientHello: %v", err)
	}
	out, err := hello.Fragment(2)
	if err != nil {
		t.Fatalf("Fragment: %v", err)
	}
	records := splitRecords(t, out)
	if len(records) != 2 {
		t.Fatalf("record count = %d, want 2", len(records))
	}
	var reassembled []byte
	for _, r := range records {
		reassembled = append(reassembled, r[5:]...)
	}
	if !bytes.Equal(reassembled, rec[5:]) {
		t.Fatal("reassembled handshake differs from the original")
	}
}
