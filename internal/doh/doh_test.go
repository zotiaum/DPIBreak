package doh

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestLookupIPOverDoH performs a real resolution over DNS over HTTPS.
func TestLookupIPOverDoH(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	r := NewResolver()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ips, err := r.LookupIP(ctx, "example.com")
	if err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if len(ips) == 0 {
		t.Fatal("no addresses returned")
	}
	for _, ip := range ips {
		if ip.To4() == nil && ip.To16() == nil {
			t.Fatalf("invalid address %v", ip)
		}
	}
}

// TestLookupIPLiteral checks that a literal address is returned as is.
func TestLookupIPLiteral(t *testing.T) {
	r := NewResolver()
	ips, err := r.LookupIP(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "127.0.0.1" {
		t.Fatalf("got %v, want [127.0.0.1]", ips)
	}
}

// TestLocalServerAnswers proves that the local resolver answers queries that
// it forwards over DoH.
func TestLocalServerAnswers(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	r := NewResolver()
	srv := NewServer("127.0.0.1:0", r)
	if err := srv.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Stop()

	// The server binds a fixed port, so query it directly.
	client := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := client.Dial("udp", srv.BoundAddr())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	msg := new(dnsMsg)
	msg.SetQuestion(fqdn("example.com"), dnsTypeA())
	packed, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	if _, err := conn.Write(packed); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	resp := new(dnsMsg)
	if err := resp.Unpack(buf[:n]); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(resp.Answer) == 0 {
		t.Fatalf("no answers, rcode %v", resp.Rcode)
	}
}
