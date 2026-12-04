// Package doh implements DNS over HTTPS (RFC 8484) resolution plus a local
// DNS server that forwards every query upstream over an encrypted channel.
//
// The local server is what removes the DNS leak: applications keep using the
// operating system resolver (127.0.0.1), but the actual lookup never leaves
// the machine in clear text.
package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DefaultEndpoints are the public DoH resolvers used for lookups.
var DefaultEndpoints = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/dns-query",
}

// Resolver performs DNS queries over HTTPS.
type Resolver struct {
	Endpoints []string
	Client    *http.Client

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	ips     []net.IP
	expires time.Time
}

// NewResolver builds a resolver with sane defaults.
func NewResolver() *Resolver {
	return &Resolver{
		Endpoints: append([]string(nil), DefaultEndpoints...),
		Client: &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				ForceAttemptHTTP2:   true,
				IdleConnTimeout:     30 * time.Second,
				TLSHandshakeTimeout: 6 * time.Second,
			},
		},
		cache: map[string]cacheEntry{},
	}
}

// LookupIP resolves a hostname to A and AAAA records using DoH.
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if host == "" {
		return nil, errors.New("doh: empty host")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}

	r.mu.Lock()
	entry, ok := r.cache[host]
	r.mu.Unlock()
	if ok && time.Now().Before(entry.expires) {
		return entry.ips, nil
	}

	var lastErr error
	for _, endpoint := range r.Endpoints {
		ips, err := r.queryEndpoint(ctx, endpoint, host)
		if err == nil && len(ips) > 0 {
			r.mu.Lock()
			r.cache[host] = cacheEntry{ips: ips, expires: time.Now().Add(5 * time.Minute)}
			r.mu.Unlock()
			return ips, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("doh: no addresses returned")
	}
	return nil, lastErr
}

// queryEndpoint sends a single DoH query and extracts the address records.
func (r *Resolver) queryEndpoint(ctx context.Context, endpoint, host string) ([]net.IP, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(host), dns.TypeA)
	msg.RecursionDesired = true

	packed, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: %s returned %s", endpoint, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}

	answer := new(dns.Msg)
	if err := answer.Unpack(body); err != nil {
		return nil, err
	}
	var ips []net.IP
	for _, rr := range answer.Answer {
		switch v := rr.(type) {
		case *dns.A:
			ips = append(ips, v.A)
		case *dns.AAAA:
			ips = append(ips, v.AAAA)
		}
	}
	return ips, nil
}

// Server is a local DNS server that answers queries through DoH.
type Server struct {
	Resolver *Resolver
	Addr     string

	udp *dns.Server
	tcp *dns.Server

	mu   sync.Mutex
	real string
}

// BoundAddr returns the address the server actually listens on. It differs
// from Addr when the configured port is zero.
func (s *Server) BoundAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.real != "" {
		return s.real
	}
	return s.Addr
}

// NewServer creates a local DNS server bound to addr (for example
// "127.0.0.1:5353").
func NewServer(addr string, resolver *Resolver) *Server {
	return &Server{Resolver: resolver, Addr: addr}
}

// Start serves DNS over UDP and TCP until Stop is called.
func (s *Server) Start() error {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		s.handle(w, r)
	})

	pc, err := net.ListenPacket("udp", s.Addr)
	if err != nil {
		return fmt.Errorf("doh: listen udp: %w", err)
	}
	s.udp = &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = s.udp.ActivateAndServe() }()

	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("doh: listen tcp: %w", err)
	}
	s.tcp = &dns.Server{Listener: ln, Handler: handler}
	go func() { _ = s.tcp.ActivateAndServe() }()

	s.mu.Lock()
	s.real = pc.LocalAddr().String()
	s.mu.Unlock()

	return nil
}

// Stop shuts the server down.
func (s *Server) Stop() error {
	var firstErr error
	if s.udp != nil {
		if err := s.udp.Shutdown(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.tcp != nil {
		if err := s.tcp.Shutdown(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// handle answers a query by resolving it over DoH.
func (s *Server) handle(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = false

	if len(r.Question) == 0 {
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	if q.Qclass != dns.ClassINET {
		m.Rcode = dns.RcodeNotImplemented
		_ = w.WriteMsg(m)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := s.Resolver.LookupIP(ctx, trimDot(q.Name))
	if err != nil {
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}

	ttl := uint32(120)
	for _, ip := range ips {
		switch {
		case ip.To4() != nil:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   ip.To4(),
			})
		default:
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: ip.To16(),
			})
		}
	}
	_ = w.WriteMsg(m)
}

// trimDot removes the trailing dot of a fully qualified domain name.
func trimDot(name string) string {
	if len(name) > 0 && name[len(name)-1] == '.' {
		return name[:len(name)-1]
	}
	return name
}
