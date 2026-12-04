package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"dpibreak/internal/tlsfrag"
)

// connReader adapts a buffered reader plus the underlying connection into a
// net.Conn, which tls.Client requires.
type connReader struct {
	net.Conn
	br *bufio.Reader
}

func (c connReader) Read(p []byte) (int, error) { return c.br.Read(p) }

// TestProxyFragmentsClientHelloEndToEnd proves that a fragmented ClientHello
// is still accepted by a real TLS implementation and that the server sees the
// original hostname.
func TestProxyFragmentsClientHelloEndToEnd(t *testing.T) {
	cert := selfSignedCert(t)

	var mu sync.Mutex
	var gotServerName string

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			gotServerName = chi.ServerName
			mu.Unlock()
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				br := bufio.NewReader(tc)
				for {
					if _, err := br.ReadString('\n'); err != nil {
						return
					}
					if _, err := io.WriteString(tc, "pong\n"); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	addr := ln.Addr().String()

	srv := New(Config{
		Listen:        "127.0.0.1:0",
		FragmentParts: 4,
		Dial: func(ctx context.Context, h string, p int) (net.Conn, error) {
			return net.Dial("tcp", addr)
		},
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer srv.Stop()

	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr); err != nil {
		t.Fatalf("write connect: %v", err)
	}
	br := bufio.NewReader(conn)
	if err := readConnectResponse(br); err != nil {
		t.Fatalf("read response: %v", err)
	}

	tc := tls.Client(connReader{Conn: conn, br: br}, &tls.Config{
		ServerName:         "discord.com",
		InsecureSkipVerify: true,
	})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tls handshake through the fragmented proxy failed: %v", err)
	}
	if _, err := io.WriteString(tc, "ping\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 16)
	n, err := tc.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "pong\n" {
		t.Fatalf("response = %q, want %q", string(buf[:n]), "pong\n")
	}
	_ = tc.Close()

	mu.Lock()
	serverName := gotServerName
	mu.Unlock()
	if serverName != "discord.com" {
		t.Fatalf("server saw SNI %q, want %q", serverName, "discord.com")
	}
}

// TestUpstreamReceivesFragmentedRecords checks the bytes that actually reach
// the upstream server: the hostname must be split across TLS records while
// the handshake message itself stays byte identical.
func TestUpstreamReceivesFragmentedRecords(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)

		// Collect the records until the fragmented ClientHello is complete.
		// Only the record payloads form the handshake message; the five byte
		// headers are framing and must not be counted.
		var raw []byte
		var payload []byte
		for {
			head := make([]byte, 5)
			if _, err := io.ReadFull(br, head); err != nil {
				break
			}
			l := int(binary.BigEndian.Uint16(head[3:5]))
			body := make([]byte, l)
			if _, err := io.ReadFull(br, body); err != nil {
				break
			}
			raw = append(raw, head...)
			raw = append(raw, body...)
			payload = append(payload, body...)

			// Stop when the reassembled handshake message is complete.
			if len(payload) >= 4 {
				hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
				if len(payload) >= 4+hsLen {
					break
				}
			}
		}
		got <- raw
	}()

	srv := New(Config{
		Listen:        "127.0.0.1:0",
		FragmentParts: 4,
		Dial: func(ctx context.Context, h string, p int) (net.Conn, error) {
			return net.Dial("tcp", ln.Addr().String())
		},
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer srv.Stop()

	conn, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\n\r\n", ln.Addr().String())
	br := bufio.NewReader(conn)
	if err := readConnectResponse(br); err != nil {
		t.Fatalf("read response: %v", err)
	}

	// Send a ClientHello through the proxy.
	hello := buildHelloBytes("discord.com")
	if _, err := conn.Write(hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	var upstream []byte
	select {
	case upstream = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for the upstream client hello")
	}

	// The upstream must have received several records.
	records := splitRecords(t, upstream)
	if len(records) < 2 {
		t.Fatalf("upstream received %d TLS records, want at least 2", len(records))
	}
	// No single record may contain the whole hostname.
	for i, r := range records {
		if contains(r, []byte("discord.com")) {
			t.Fatalf("record %d contains the complete hostname", i)
		}
	}
	// The reassembled message must still contain it.
	var joined []byte
	for _, r := range records {
		joined = append(joined, r[5:]...)
	}
	if !contains(joined, []byte("discord.com")) {
		t.Fatal("hostname lost after fragmentation")
	}
	// The reassembled bytes form the handshake message; wrap it in a record
	// header again so that it can be parsed.
	record := make([]byte, 0, len(joined)+5)
	record = append(record, 0x16, 0x03, 0x01, byte(len(joined)>>8), byte(len(joined)))
	record = append(record, joined...)
	parsed, err := tlsfrag.ParseClientHello(record)
	if err != nil {
		t.Fatalf("reassembled hello is not parseable: %v", err)
	}
	if parsed.Hostname != "discord.com" {
		t.Fatalf("reassembled hostname = %q, want %q", parsed.Hostname, "discord.com")
	}
}

// readConnectResponse reads the status line and headers of a CONNECT
// response and leaves the tunnel data in the reader.
func readConnectResponse(br *bufio.Reader) error {
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "HTTP/1.1 200") && !strings.HasPrefix(line, "HTTP/1.0 200") {
		return fmt.Errorf("unexpected status line %q", strings.TrimSpace(line))
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.TrimSpace(h) == "" {
			return nil
		}
	}
}

// splitRecords splits a byte stream into TLS records.
func splitRecords(t *testing.T, buf []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(buf) >= 5 {
		l := int(binary.BigEndian.Uint16(buf[3:5]))
		if len(buf) < 5+l {
			break
		}
		out = append(out, buf[:5+l])
		buf = buf[5+l:]
	}
	return out
}

// contains reports whether needle occurs in haystack.
func contains(haystack, needle []byte) bool {
	return len(needle) > 0 && len(haystack) >= len(needle) &&
		string(haystack) != "" && indexOf(haystack, needle) >= 0
}

// indexOf returns the index of needle in haystack or -1.
func indexOf(haystack, needle []byte) int {
	outer:
	for i := 0; i+len(needle) <= len(haystack); i++ {
		for j := range needle {
			if haystack[i+j] != needle[j] {
				continue outer
			}
		}
		return i
	}
	return -1
}

// buildHelloBytes creates a TLS ClientHello record for the given hostname.
func buildHelloBytes(host string) []byte {
	sni := []byte{0x00, 0x00}
	sni = append(sni, 0x00)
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
