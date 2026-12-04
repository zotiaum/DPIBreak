//go:build windows

package windivert

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"dpibreak/internal/tlsfrag"
)

// Engine captures outbound traffic with WinDivert and rewrites it:
//
//   - TLS ClientHello segments are split so that the SNI hostname spans
//     several TCP segments. The byte stream stays identical (only the
//     segmentation changes), so TCP sequence accounting remains valid and
//     the handshake still succeeds, while a middlebox that inspects the
//     first segment never sees a complete domain name.
//
//   - Plain DNS queries are redirected to the local resolver, which answers
//     them over DoH. No clear text DNS query ever reaches the network.
//
//   - QUIC (UDP/443) is dropped so that browsers fall back to TCP, where
//     the fragmentation applies.
type Engine struct {
	// DNSRedirectIP/DNSPort is the local address queries are sent to.
	DNSRedirectIP [4]byte
	DNSPort       uint16
	// BlockQUIC drops outbound UDP/443.
	BlockQUIC bool
	// SplitHostnames limits fragmentation to the given hosts. Empty means all.
	SplitHostnames []string
	// Logger receives log lines.
	Logger func(format string, args ...any)

	mu       sync.Mutex
	flows    map[flowKey]*flow
	closed   bool
	hTLS     Handle
	hDNS     Handle
	hQUIC    Handle
	wg       sync.WaitGroup
	stopCh   chan struct{}
	stopOnce sync.Once
}

// flowKey identifies a TCP flow direction.
type flowKey struct {
	srcIP   [4]byte
	dstIP   [4]byte
	srcPort uint16
	dstPort uint16
}

// flow keeps the reassembly state of one TCP stream.
type flow struct {
	key       flowKey
	tmpl      *template
	nextSeq   uint32
	haveSeq   bool
	buf       []byte
	bufStart  uint32
	fragments int
	done      bool
	seenSNI   bool
}

// template holds the header material needed to forge new segments.
type template struct {
	eth  []byte
	ip   []byte
	tcp  []byte
	ack  uint32
	flags byte
	id   uint16
}

// NewEngine creates an engine that is not yet started.
func NewEngine() *Engine {
	return &Engine{
		DNSRedirectIP: [4]byte{127, 0, 0, 1},
		flows:         map[flowKey]*flow{},
		stopCh:        make(chan struct{}),
	}
}

// Start opens the WinDivert handles and starts the capture loops.
func (e *Engine) Start() error {
	if !Available() {
		return errors.New("windivert: WinDivert.dll is not available; install the WinDivert driver")
	}

	hTLS, err := Open(LayerNetwork, 0, 0, "outbound and tcp and dst port 443")
	if err != nil {
		return fmt.Errorf("windivert: open tls handle: %w", err)
	}
	e.hTLS = hTLS

	hDNS, err := Open(LayerNetwork, 0, 0, "outbound and udp and dst port 53")
	if err != nil {
		_ = hTLS.Close()
		return fmt.Errorf("windivert: open dns handle: %w", err)
	}
	e.hDNS = hDNS

	if e.BlockQUIC {
		hQUIC, err := Open(LayerNetwork, 0, 0, "outbound and udp and dst port 443")
		if err != nil {
			_ = hDNS.Close()
			_ = hTLS.Close()
			return fmt.Errorf("windivert: open quic handle: %w", err)
		}
		e.hQUIC = hQUIC
	}

	e.wg.Add(3)
	go e.loop(e.hTLS, e.handleTLSPacket)
	go e.loop(e.hDNS, e.handleDNSPacket)
	if e.hQUIC != 0 {
		e.wg.Add(1)
		go e.loop(e.hQUIC, func(h Handle, pkt *Packet, raw []byte) error {
			e.logf("windivert: dropped QUIC packet to %s:%d", ipString(pkt.DstIP), pkt.DstPort)
			return nil // not re-sent: the packet is dropped
		})
	}
	return nil
}

// Stop shuts the engine down.
func (e *Engine) Stop() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	e.mu.Unlock()

	e.stopOnce.Do(func() { close(e.stopCh) })

	var firstErr error
	for _, h := range []Handle{e.hTLS, e.hDNS, e.hQUIC} {
		if h != 0 {
			if err := h.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	e.wg.Wait()
	return firstErr
}

// loop receives packets and hands them to the handler.
func (e *Engine) loop(h Handle, handle func(Handle, *Packet, []byte) error) {
	buf := make([]byte, 65536)
	for {
		select {
		case <-e.stopCh:
			return
		default:
		}
		n, err := h.Recv(buf)
		if err != nil {
			select {
			case <-e.stopCh:
				return
			default:
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		pkt, err := Parse(raw)
		if err != nil {
			// Unparsable packet: pass it through unchanged.
			_ = h.Send(raw)
			continue
		}
		if err := handle(h, pkt, raw); err != nil {
			e.logf("windivert: %v", err)
			_ = h.Send(raw)
		}
	}
}

// handleDNSPacket redirects a DNS query to the local resolver.
func (e *Engine) handleDNSPacket(h Handle, pkt *Packet, raw []byte) error {
	// Never touch traffic that already targets the loopback interface.
	if pkt.DstIP == [4]byte{127, 0, 0, 1} {
		return h.Send(raw)
	}
	udpOff := pkt.IPHeader + int(raw[pkt.IPHeader]&0x0f)*4
	// Rewrite the destination port and address.
	binary.BigEndian.PutUint16(raw[udpOff+2:udpOff+4], e.DNSPort)
	copy(raw[pkt.IPHeader+16:pkt.IPHeader+20], e.DNSRedirectIP[:])
	// The parsed packet must reflect the new addresses so that the
	// checksums are computed over the frame that is actually sent.
	pkt.DstIP = e.DNSRedirectIP
	FixIPv4Checksum(raw, pkt.IPHeader)
	FixUDPChecksum(raw, pkt)
	e.logf("windivert: redirected DNS query to %s:%d", ipString(e.DNSRedirectIP), e.DNSPort)
	return h.Send(raw)
}

// handleTLSPacket fragments the TCP segments carrying a TLS ClientHello.
func (e *Engine) handleTLSPacket(h Handle, pkt *Packet, raw []byte) error {
	payload := pkt.Payload()
	if len(payload) == 0 {
		return h.Send(raw)
	}

	key := flowKey{srcIP: pkt.SrcIP, dstIP: pkt.DstIP, srcPort: pkt.SrcPort, dstPort: pkt.DstPort}

	e.mu.Lock()
	f, ok := e.flows[key]
	if !ok {
		f = &flow{key: key, tmpl: newTemplate(raw, pkt)}
		e.flows[key] = f
	}
	e.mu.Unlock()

	if f.done {
		return h.Send(raw)
	}

	// Only handle in-order data.
	if f.haveSeq && pkt.Seq != f.nextSeq {
		// Out of order or retransmission: forward untouched.
		return h.Send(raw)
	}
	if !f.haveSeq {
		f.haveSeq = true
		f.nextSeq = pkt.Seq
		f.bufStart = pkt.Seq
	}

	f.buf = append(f.buf, payload...)
	f.nextSeq = pkt.Seq + uint32(len(payload))

	// Try to locate a ClientHello in the reassembled stream.
	if !f.seenSNI {
		if off, hello, ok := findClientHello(f.buf); ok {
			f.seenSNI = true
			f.fragments = e.splitPointsFor(hello.HostnameLen)
			e.logf("windivert: ClientHello for %q at offset %d, splitting into %d segments",
				hello.Hostname, off, f.fragments)
			if err := e.emitSplit(h, f, off, hello); err != nil {
				return err
			}
			f.done = true
			return nil
		}
	}

	if len(f.buf) > 16384 {
		// No ClientHello in sight: flush what we have and continue raw.
		if err := e.emitBuffer(h, f, nil); err != nil {
			return err
		}
		f.done = true
		return nil
	}

	// Hold the segment until we know what to do with it.
	return nil
}

// splitPointsFor returns how many segments the hostname should be split into.
func (e *Engine) splitPointsFor(hostnameLen int) int {
	if hostnameLen <= 0 {
		return 2
	}
	n := hostnameLen / 6
	if n < 2 {
		n = 2
	}
	if n > 6 {
		n = 6
	}
	return n
}

// emitSplit re-emits the buffered stream with the SNI hostname split across
// several TCP segments.
func (e *Engine) emitSplit(h Handle, f *flow, helloOff int, hello *tlsfrag.ClientHello) error {
	// Offsets (inside f.buf) where the hostname starts and ends.
	hostStart := helloOff + hello.HostnameOffset - tlsfragRecordHeaderLen
	hostEnd := hostStart + hello.HostnameLen

	// Cut points: every hostLen/segments bytes inside the hostname.
	n := f.fragments
	if n < 2 {
		n = 2
	}
	step := hello.HostnameLen / n
	if step < 1 {
		step = 1
	}
	cuts := make([]int, 0, n-1)
	for i := 1; i < n; i++ {
		c := hostStart + i*step
		if c > hostStart && c < hostEnd && c < len(f.buf) {
			cuts = append(cuts, c)
		}
	}
	return e.emitBuffer(h, f, cuts)
}

// emitBuffer writes the buffered bytes back to the network as TCP segments,
// optionally splitting at the given cut offsets.
func (e *Engine) emitBuffer(h Handle, f *flow, cuts []int) error {
	data := f.buf
	if len(data) == 0 {
		return nil
	}
	seq := f.bufStart

	// Build the list of segment boundaries.
	bounds := append([]int{0}, cuts...)
	bounds = append(bounds, len(data))
	// Sort and deduplicate.
	ordered := bounds[:0]
	for _, b := range bounds {
		if b < 0 || b > len(data) {
			continue
		}
		if len(ordered) > 0 && ordered[len(ordered)-1] == b {
			continue
		}
		ordered = append(ordered, b)
	}

	const maxSegment = 1400
	for i := 0; i+1 < len(ordered); i++ {
		start := ordered[i]
		end := ordered[i+1]
		for start < end {
			chunkEnd := end
			if chunkEnd-start > maxSegment {
				chunkEnd = start + maxSegment
			}
			seg, err := f.tmpl.build(data[start:chunkEnd], seq)
			if err != nil {
				return err
			}
			if err := h.Send(seg); err != nil {
				return err
			}
			seq += uint32(chunkEnd - start)
			start = chunkEnd
		}
	}
	f.buf = nil
	return nil
}

// findClientHello scans a reassembled stream for a TLS ClientHello record and
// returns its offset inside the stream.
func findClientHello(stream []byte) (int, *tlsfrag.ClientHello, bool) {
	for i := 0; i+5 <= len(stream); i++ {
		if stream[i] != tlsfrag.RecordTypeHandshake {
			continue
		}
		recLen := int(binary.BigEndian.Uint16(stream[i+3 : i+5]))
		if i+5+recLen > len(stream) {
			continue // incomplete record
		}
		hello, err := tlsfrag.ParseClientHello(stream[i : i+5+recLen])
		if err != nil {
			continue
		}
		return i, hello, true
	}
	return 0, nil, false
}

// tlsfragRecordHeaderLen is the size of a TLS record header.
const tlsfragRecordHeaderLen = 5

// newTemplate captures the header material of a packet.
func newTemplate(raw []byte, pkt *Packet) *template {
	ipLen := int(raw[pkt.IPHeader]&0x0f) * 4
	tcpOff := pkt.IPHeader + ipLen
	tcpHdrLen := int(raw[tcpOff+12]>>4) * 4

	t := &template{
		eth:  append([]byte(nil), raw[:pkt.EthLen]...),
		ip:   append([]byte(nil), raw[pkt.IPHeader:pkt.IPHeader+ipLen]...),
		tcp:  append([]byte(nil), raw[tcpOff:tcpOff+tcpHdrLen]...),
		ack:  pkt.Ack,
		flags: pkt.Flags,
		id:   binary.BigEndian.Uint16(raw[pkt.IPHeader+4 : pkt.IPHeader+6]),
	}
	// Clear the IPv4 header checksum and total length; both are recomputed.
	t.ip[10] = 0
	t.ip[11] = 0
	binary.BigEndian.PutUint16(t.ip[2:4], 0)
	return t
}

// build creates a new Ethernet/IPv4/TCP frame carrying the given payload.
func (t *template) build(payload []byte, seq uint32) ([]byte, error) {
	ipLen := len(t.ip)
	tcpLen := len(t.tcp)

	out := make([]byte, 0, len(t.eth)+ipLen+tcpLen+len(payload))
	out = append(out, t.eth...)
	out = append(out, t.ip...)

	total := ipLen + tcpLen + len(payload)
	binary.BigEndian.PutUint16(out[len(t.eth)+2:len(t.eth)+4], uint16(total))
	t.id++
	binary.BigEndian.PutUint16(out[len(t.eth)+4:len(t.eth)+6], t.id)

	tcp := append([]byte(nil), t.tcp...)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	// Keep the original flags and acknowledgement number so that the
	// receiver's sequence accounting stays intact.
	tcp[13] = t.flags
	binary.BigEndian.PutUint32(tcp[8:12], t.ack)
	binary.BigEndian.PutUint16(tcp[16:18], 0)
	out = append(out, tcp...)
	out = append(out, payload...)

	// Recompute the checksums.
	pkt := &Packet{IPHeader: len(t.eth), SrcIP: ipOf(t.ip, 12), DstIP: ipOf(t.ip, 16)}
	FixIPv4Checksum(out, pkt.IPHeader)
	FixTCPChecksum(out, pkt)
	return out, nil
}

// ipOf extracts a four byte address from an IPv4 header.
func ipOf(ip []byte, off int) [4]byte {
	var a [4]byte
	copy(a[:], ip[off:off+4])
	return a
}

// ipString formats an IPv4 address.
func ipString(ip [4]byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
}

func (e *Engine) logf(format string, args ...any) {
	if e.Logger != nil {
		e.Logger(format, args...)
	}
}
