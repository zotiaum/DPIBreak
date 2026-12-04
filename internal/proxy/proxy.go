// Package proxy implements a local HTTP CONNECT / SOCKS5 proxy that fragments
// the TLS ClientHello of the client-to-server direction.
//
// The fragmentation happens at the TLS record layer, which RFC 8446 section
// 5.1 explicitly allows ("handshake messages MAY be fragmented across
// records"). Because the handshake *message* bytes stay identical, the
// transcript hash, the certificate validation and the end-to-end encryption
// are all unaffected: the server reassembles the fragments and sees a
// perfectly valid ClientHello.
//
// A middlebox that inspects the first record it sees only finds a truncated
// hostname, so the domain name cannot be matched against a blocklist.
package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"dpibreak/internal/doh"
	"dpibreak/internal/tlsfrag"
)

// Config configures the proxy server.
type Config struct {
	// Listen is the local address to bind, e.g. "127.0.0.1:8890".
	Listen string
	// Resolver resolves target host names over DoH so that no clear text DNS
	// query ever leaves the machine.
	Resolver *doh.Resolver
	// FragmentParts is the number of TLS records the ClientHello is split
	// into. Values below 2 disable fragmentation.
	FragmentParts int
	// DialTimeout bounds the connection to the upstream server.
	DialTimeout time.Duration
	// Logger receives human readable log lines. May be nil.
	Logger func(format string, args ...any)
	// Dial connects to the upstream server. When nil a DoH based dialer is
	// used. Tests inject their own dialer.
	Dial func(ctx context.Context, host string, port int) (net.Conn, error)
}

// Server is the local proxy.
type Server struct {
	cfg Config

	mu      sync.Mutex
	ln      net.Listener
	closed  bool
	conns   map[net.Conn]struct{}
	wg      sync.WaitGroup
	stopped chan struct{}
}

// New creates a proxy server.
func New(cfg Config) *Server {
	if cfg.Resolver == nil {
		cfg.Resolver = doh.NewResolver()
	}
	if cfg.FragmentParts < 2 {
		cfg.FragmentParts = 2
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	return &Server{cfg: cfg, conns: map[net.Conn]struct{}{}, stopped: make(chan struct{})}
}

// Start binds the listener and serves in the background.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("proxy: listen: %w", err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				s.mu.Lock()
				closed := s.closed
				s.mu.Unlock()
				if closed {
					return
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue
				}
				return
			}
			s.track(conn)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer s.untrack(conn)
				s.handle(conn)
			}()
		}
	}()
	return nil
}

// Addr returns the bound address.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Stop closes the listener and all active connections.
func (s *Server) Stop() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stopped)
	ln := s.ln
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

func (s *Server) track(c net.Conn) {
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) logf(format string, args ...any) {
	if s.cfg.Logger != nil {
		s.cfg.Logger(format, args...)
	}
}

// handle dispatches a connection to the HTTP or SOCKS5 handler.
func (s *Server) handle(conn net.Conn) {
	br := bufio.NewReader(conn)
	peek, err := br.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}
	switch peek[0] {
	case 0x05:
		s.handleSocks5(conn, br)
	default:
		s.handleHTTP(conn, br)
	}
}

// handleHTTP implements an HTTP/1.1 proxy supporting CONNECT tunnels and
// absolute-URI requests.
func (s *Server) handleHTTP(conn net.Conn, br *bufio.Reader) {
	req, err := httpReadRequest(br)
	if err != nil {
		s.logf("proxy: bad http request: %v", err)
		_ = conn.Close()
		return
	}

	if req.method == "CONNECT" {
		host, port, err := splitHostPort(req.target, 443)
		if err != nil {
			s.writeStatus(conn, 400, "Bad Request")
			_ = conn.Close()
			return
		}
		up, err := s.dialUpstream(host, port)
		if err != nil {
			s.logf("proxy: connect %s:%d failed: %v", host, port, err)
			s.writeStatus(conn, 502, "Bad Gateway")
			_ = conn.Close()
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		s.relay(conn, br, up)
		return
	}

	// Plain HTTP request with an absolute URI.
	if !strings.Contains(req.target, "://") {
		s.writeStatus(conn, 400, "Bad Request")
		_ = conn.Close()
		return
	}
	rest := req.target[strings.Index(req.target, "://")+3:]
	hostport := rest
	if idx := strings.IndexAny(rest, "/"); idx >= 0 {
		hostport = rest[:idx]
	}
	path := "/"
	if idx := strings.IndexAny(rest, "/"); idx >= 0 {
		path = rest[idx:]
	}
	host, port, err := splitHostPort(hostport, 80)
	if err != nil {
		s.writeStatus(conn, 400, "Bad Request")
		_ = conn.Close()
		return
	}
	up, err := s.dialUpstream(host, port)
	if err != nil {
		s.writeStatus(conn, 502, "Bad Gateway")
		_ = conn.Close()
		return
	}
	defer up.Close()

	// Rewrite the request line to origin form and forward the headers.
	out := req.method + " " + path + " " + req.proto + "\r\n"
	for k, v := range req.header {
		for _, vv := range v {
			out += k + ": " + vv + "\r\n"
		}
	}
	out += "\r\n"
	if _, err := up.Write([]byte(out)); err != nil {
		_ = conn.Close()
		return
	}
	// Body and response.
	go func() { _, _ = io.Copy(up, br) }()
	_, _ = io.Copy(conn, up)
}

// handleSocks5 implements the subset of SOCKS5 needed for TCP tunneling.
func (s *Server) handleSocks5(conn net.Conn, br *bufio.Reader) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		_ = conn.Close()
		return
	}
	if head[0] != 0x05 {
		_ = conn.Close()
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		_ = conn.Close()
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		_ = conn.Close()
		return
	}
	if req[0] != 0x05 || req[1] != 0x01 { // only CONNECT
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			_ = conn.Close()
			return
		}
		host = net.IP(buf).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			_ = conn.Close()
			return
		}
		name := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, name); err != nil {
			_ = conn.Close()
			return
		}
		host = string(name)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			_ = conn.Close()
			return
		}
		host = net.IP(buf).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}
	pbuf := make([]byte, 2)
	if _, err := io.ReadFull(br, pbuf); err != nil {
		_ = conn.Close()
		return
	}
	port := int(binary.BigEndian.Uint16(pbuf))

	up, err := s.dialUpstream(host, port)
	if err != nil {
		s.logf("proxy: socks connect %s:%d failed: %v", host, port, err)
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	s.relay(conn, br, up)
}

// dialUpstream resolves the host over DoH and connects to it.
func (s *Server) dialUpstream(host string, port int) (net.Conn, error) {
	if s.cfg.Dial != nil {
		return s.cfg.Dial(context.Background(), host, port)
	}
	ips, err := s.cfg.Resolver.LookupIP(dialCtx(), host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)), s.cfg.DialTimeout)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no addresses")
	}
	return nil, lastErr
}

// bufferedConn pairs a connection with the buffered reader that was used to
// parse the request headers, so that no buffered tunnel bytes are lost.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.br.Read(p) }

// relay moves data between the client and the upstream server, fragmenting
// the TLS ClientHello on the way to the server.
func (s *Server) relay(client net.Conn, br *bufio.Reader, up net.Conn) {
	defer client.Close()
	defer up.Close()

	clientSide := bufferedConn{Conn: client, br: br}

	// Read exactly the first TLS record of the client stream: it may be a
	// ClientHello that we want to fragment. The record length is known after
	// the five byte header, so the amount of data to wait for is exact.
	buf := make([]byte, 0, 16384)
	tmp := make([]byte, 16384)

	readMore := func() error {
		n, err := clientSide.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		return err
	}

	for len(buf) < 5 {
		if err := readMore(); err != nil {
			if len(buf) > 0 {
				_, _ = up.Write(buf)
			}
			return
		}
	}

	if buf[0] == tlsfrag.RecordTypeHandshake {
		recLen := int(binary.BigEndian.Uint16(buf[3:5]))
		want := 5 + recLen
		for len(buf) < want {
			if err := readMore(); err != nil {
				break
			}
		}
	}

	out := buf
	if len(buf) >= 5 && buf[0] == tlsfrag.RecordTypeHandshake {
		recLen := int(binary.BigEndian.Uint16(buf[3:5]))
		if len(buf) >= 5+recLen {
			if hello, err := tlsfrag.ParseClientHello(buf[:5+recLen]); err == nil {
				if frag, err := hello.Fragment(s.cfg.FragmentParts); err == nil {
					out = frag
					s.logf("proxy: fragmented SNI %q into %d TLS records", hello.Hostname, s.cfg.FragmentParts)
				}
			}
		}
	}
	if _, err := up.Write(out); err != nil {
		return
	}

	// Bidirectional copy for the rest of the tunnel.
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, clientSide)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up)
		done <- struct{}{}
	}()
	<-done
}

// upRead reads from the client connection into buf.
func upRead(c net.Conn, buf []byte) (int, error) {
	return c.Read(buf)
}


// dialCtx returns the context used for upstream name resolution.
func dialCtx() context.Context {
	return context.Background()
}

// httpRequest is a parsed HTTP request line plus headers.
type httpRequest struct {
	method string
	target string
	proto  string
	header http.Header
}

// httpReadRequest parses an HTTP request line and headers.
func httpReadRequest(br *bufio.Reader) (*httpRequest, error) {
	line, err := readLine(br)
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed request line %q", line)
	}
	req := &httpRequest{method: parts[0], target: parts[1], proto: parts[2], header: http.Header{}}
	for {
		l, err := readLine(br)
		if err != nil {
			return nil, err
		}
		if l == "" {
			break
		}
		idx := strings.Index(l, ":")
		if idx < 0 {
			continue
		}
		key := httpCanonical(l[:idx])
		val := strings.TrimSpace(l[idx+1:])
		req.header[key] = append(req.header[key], val)
	}
	return req, nil
}

// readLine reads a single CRLF terminated line.
func readLine(br *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimSuffix(strings.TrimSuffix(sb.String(), "\n"), "\r"), nil
		}
		sb.WriteByte(b)
	}
}

// httpCanonical canonicalizes a header name.
func httpCanonical(name string) string {
	parts := strings.Split(strings.ToLower(name), "-")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, "-")
}

// splitHostPort splits a host:port pair, adding a default port if missing.
func splitHostPort(target string, defaultPort int) (string, int, error) {
	if target == "" {
		return "", 0, errors.New("empty target")
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		if strings.Contains(err.Error(), "too many colons") {
			return "", 0, err
		}
		host = target
		portStr = strconv.Itoa(defaultPort)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("bad port %q", portStr)
	}
	if host == "" {
		return "", 0, errors.New("empty host")
	}
	return host, port, nil
}

// writeStatus writes a minimal HTTP error response.
func (s *Server) writeStatus(conn net.Conn, code int, reason string) {
	body := reason
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s", code, reason, len(body), body)
}
