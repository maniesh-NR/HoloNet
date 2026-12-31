package quic

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Connection state machine. The transport is a net.PacketConn (UDP); TLS is
// provided by stdlib crypto/tls QUICConn (RFC 9001 mapping), while this file
// implements packets, frames, loss recovery (single RTO), flow control and
// the stream/datagram APIs.

const (
	lvlInitial   = 0
	lvlHandshake = 1
	lvl1RTT      = 2
	numSpaces    = 3
)

// Packet-space sizes.
const (
	maxDatagramSize    = 1200
	maxFrameData       = 1100 // per-STREAM-frame payload cap
	initialRTO         = 500 * time.Millisecond
	maxRetransmitTries = 10
	keepAliveInterval  = 15 * time.Second
	defaultIdleTimeout = 30 * time.Second
	recvWindow         = 8 << 20 // per-stream and connection receive window
	dgramQueueLen      = 128
)

// Errors surfaced by the connection.
var (
	ErrClosed            = errors.New("quic: connection closed")
	ErrHandshakeTimeout  = errors.New("quic: handshake timeout")
	ErrDatagramNoSupport = errors.New("quic: peer did not advertise QUIC datagram support (RFC 9221)")
	ErrStreamReadOnly    = errors.New("quic: stream is receive-only")
	ErrWriteOnly         = errors.New("quic: stream is send-only")
)

// Config holds dial-time options.
type Config struct {
	TLSConfig         *tls.Config
	HandshakeTimeout  time.Duration // default 10s
	IdleTimeout       time.Duration // default 30s
	KeepAliveInterval time.Duration // default 15s; negative disables
}

func (cfg *Config) fill() *Config {
	c := *cfg
	if c.HandshakeTimeout == 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = defaultIdleTimeout
	}
	if c.KeepAliveInterval == 0 {
		c.KeepAliveInterval = keepAliveInterval
	}
	return &c
}

// Conn is an established or establishing QUIC connection. All exported
// methods are safe for concurrent use.
type Conn struct {
	pc    net.PacketConn
	raddr net.Addr
	cfg   *Config
	tls   *tls.QUICConn

	localCID []byte // our source connection ID
	origDCID []byte // the DCID we used to reach the server (Initial keys)
	peerCID  []byte // server's SCID / initial_source_connection_id

	// --- loop-goroutine-owned state (no locking) ---
	writeKeys [numSpaces]*protectionKeys
	readKeys  [numSpaces]*protectionKeys
	sendPN    [numSpaces]uint64
	largestRecvPN [numSpaces]uint64
	hasRecv   [numSpaces]bool
	sent      [numSpaces][]*sentPacket
	largestAcked uint64

	cryptoPend [numSpaces][]*cryptoSeg
	cryptoRecv [numSpaces]*cryptoReasm
	expectedCryptoLevel int

	acks       [numSpaces]*ackTracker
	maxDataPend     bool
	maxStreamDataPend []msdUpdate
	pingPend   bool
	pathRespP  [][8]byte
	closePend  bool
	rtoCur     time.Duration
	rtoTries   int
	lastRecv   time.Time
	lastSend   time.Time

	// --- shared state (guarded by smu) ---
	smu      sync.Mutex
	waiters  []chan struct{}
	streams  map[uint64]*Stream
	dgOut    [][]byte
	fcInFlight uint64 // bytes sent-but-unacked against peer's max_data
	fcMax    uint64 // peer's max_data for us

	tpPeer     *TransportParams
	bidiOpened uint64
	uniOpened  uint64
	peerMaxBidi uint64
	peerMaxUni  uint64
	recvConsumed uint64
	recvAdvertised uint64

	uniAccept chan *Stream
	dgCh      chan []byte

	handshakeOnce sync.Once
	handshakeCh   chan struct{}

	kickCh  chan struct{}
	closeCh chan struct{} // closed when run() exits
	closeOnce sync.Once
	mu      sync.Mutex // protects err / graceful
	err     error
	graceful bool
}

type cryptoSeg struct {
	off  uint64
	data []byte
}

type streamRef struct {
	s    *Stream
	off  uint64
	n    int
	fin  bool
}

type sentPacket struct {
	pn     uint64
	level  int
	at     time.Time
	crypto []*cryptoSeg
	stream []streamRef
}

type msdUpdate struct {
	id uint64
	v  uint64
}

// cryptoReasm reassembles CRYPTO frames into a contiguous stream.
type cryptoReasm struct {
	base uint64
	holes map[uint64][]byte
}

func newCryptoReasm() *cryptoReasm { return &cryptoReasm{holes: map[uint64][]byte{}} }

// push stores data at off and returns the now-contiguous run starting at
// base (advancing base), or nil.
func (r *cryptoReasm) push(off uint64, data []byte) []byte {
	if off < r.base { // duplicate covering old data
		if off+uint64(len(data)) <= r.base {
			return nil
		}
		cut := r.base - off
		data = data[cut:]
		off = r.base
	}
	if off == r.base {
		r.base += uint64(len(data))
		for {
			nxt, ok := r.holes[r.base]
			if !ok {
				break
			}
			delete(r.holes, r.base)
			data = append(data, nxt...) // data is a fresh copy each time
			r.base += uint64(len(nxt))
		}
		return data
	}
	r.holes[off] = append([]byte(nil), data...)
	return nil
}

// ackTracker records received packet numbers pending acknowledgement.
type ackTracker struct {
	pns      []uint64 // sorted ascending
	largest  uint64
	needSend bool
}

func (a *ackTracker) add(pn uint64) {
	a.largest = pn // called in processing order; store max
	i := 0
	for i < len(a.pns) && a.pns[i] < pn {
		i++
	}
	if i < len(a.pns) && a.pns[i] == pn {
		return
	}
	a.pns = append(a.pns, 0)
	copy(a.pns[i+1:], a.pns[i:])
	a.pns[i] = pn
	if len(a.pns) > 64 {
		a.pns = a.pns[len(a.pns)-64:]
	}
	a.needSend = true
}

// ranges returns inclusive ranges, largest first.
func (a *ackTracker) ranges() [][2]uint64 {
	var out [][2]uint64
	for i := len(a.pns) - 1; i >= 0; {
		hi := a.pns[i]
		lo := hi
		for i > 0 && a.pns[i-1] == lo-1 {
			i--
			lo = a.pns[i]
		}
		out = append(out, [2]uint64{lo, hi})
		i--
	}
	return out
}

// Dial establishes a QUIC connection over pc to raddr and blocks until the
// TLS+QUIC handshake completes. The PacketConn stays owned by the caller
// (Conn.Close does not close it).
func Dial(ctx context.Context, pc net.PacketConn, raddr net.Addr, cfg *Config) (*Conn, error) {
	if cfg == nil || cfg.TLSConfig == nil {
		return nil, errors.New("quic: TLSConfig required")
	}
	tcfg := cfg.TLSConfig.Clone()
	tcfg.MinVersion = tls.VersionTLS13
	if len(tcfg.NextProtos) == 0 {
		tcfg.NextProtos = []string{"h3"}
	}
	c := newConn(pc, raddr, cfg.fill())
	c.tls = tls.QUICClient(&tls.QUICConfig{TLSConfig: tcfg})
	c.tls.SetTransportParameters(EncodeClientTransportParams())
	// Initial keys for both directions from the original DCID.
	cs, ss := initialSecrets(c.origDCID)
	var err error
	if c.writeKeys[lvlInitial], err = initialKeys(cs); err != nil {
		return nil, err
	}
	if c.readKeys[lvlInitial], err = initialKeys(ss); err != nil {
		return nil, err
	}
	if err := c.tls.Start(ctx); err != nil {
		return nil, fmt.Errorf("quic: tls start: %w", err)
	}
	c.drainTLSEvents()
	go c.readLoop()
	go c.run()
	if err := c.flush(); err != nil {
		return nil, err
	}
	select {
	case <-c.handshakeCh:
		return c, nil
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	case <-c.closeCh:
		return nil, c.errorOr(ErrHandshakeTimeout)
	}
}

func newConn(pc net.PacketConn, raddr net.Addr, cfg *Config) *Conn {
	c := &Conn{
		pc:       pc,
		raddr:    raddr,
		cfg:      cfg,
		localCID: randCID(8),
		origDCID: randCID(8),
		streams:  map[uint64]*Stream{},
		uniAccept: make(chan *Stream, 16),
		dgCh:     make(chan []byte, dgramQueueLen),
		handshakeCh: make(chan struct{}),
		kickCh:   make(chan struct{}, 1),
		closeCh:  make(chan struct{}),
		rtoCur:   initialRTO,
		lastSend: time.Now(),
		lastRecv: time.Now(),
	}
	for i := 0; i < numSpaces; i++ {
		c.cryptoRecv[i] = newCryptoReasm()
		c.acks[i] = &ackTracker{}
	}
	return c
}

func randCID(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("quic: entropy unavailable")
	}
	return b
}

// ---- loop goroutine ----

func (c *Conn) run() {
	defer c.finish()
	for {
		c.feedCryptoAll()
		if err := c.flush(); err != nil {
			c.fail(err)
			return
		}
		d, reason := c.nextTimer()
		var timerC <-chan time.Time
		var timer *time.Timer
		if d >= 0 {
			timer = time.NewTimer(d)
			timerC = timer.C
		}
		select {
		case <-c.kickCh:
		case raw, ok := <-c.rawIn:
			if !ok {
				if timer != nil {
					timer.Stop()
				}
				c.fail(errors.New("quic: udp socket closed"))
				return
			}
			c.processDatagram(raw)
		case <-timerC:
			c.onTimeout(reason)
		case <-c.closeSignal():
			if timer != nil {
				timer.Stop()
			}
			return
		}
		if timer != nil {
			timer.Stop()
		}
		if c.graceful {
			c.sendCloseFrame(true)
			return
		}
	}
}

func (c *Conn) closeSignal() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeCh
}

func (c *Conn) nextTimer() (time.Duration, string) {
	now := time.Now()
	best := time.Duration(-1)
	reason := ""
	consider := func(at time.Time, r string) {
		d := at.Sub(now)
		if d < 0 {
			d = 0
		}
		if best < 0 || d < best {
			best, reason = d, r
		}
	}
	// Retransmission.
	var oldest time.Time
	for s := 0; s < numSpaces; s++ {
		for _, p := range c.sent[s] {
			if oldest.IsZero() || p.at.Before(oldest) {
				oldest = p.at
			}
		}
	}
	if !oldest.IsZero() {
		consider(oldest.Add(c.rtoCur), "rto")
	}
	// Handshake stall.
	if !c.handshakeDone() && len(c.cryptoPendSent()) == 0 {
		consider(c.lastSend.Add(c.cfg.HandshakeTimeout), "handshake")
	}
	// Keepalive + idle.
	ka := c.cfg.KeepAliveInterval
	if ka > 0 {
		consider(c.lastSend.Add(ka), "keepalive")
	}
	consider(c.lastRecv.Add(c.cfg.IdleTimeout), "idle")
	return best, reason
}

func (c *Conn) onTimeout(reason string) {
	now := time.Now()
	switch reason {
	case "idle":
		c.fail(errors.New("quic: idle timeout"))
	case "handshake":
		c.fail(fmt.Errorf("quic: %w (no server response)", ErrHandshakeTimeout))
	case "rto":
		c.retransmitAll(now)
	case "keepalive":
		c.pingPend = true
	}
}

func (c *Conn) cryptoPendSent() (n int) {
	for s := 0; s < numSpaces; s++ {
		n += len(c.sent[s])
	}
	return n
}

func (c *Conn) retransmitAll(now time.Time) {
	c.rtoTries++
	if c.rtoTries > maxRetransmitTries {
		c.fail(errors.New("quic: too many retransmission timeouts"))
		return
	}
	c.rtoCur *= 2
	for s := 0; s < numSpaces; s++ {
		for _, p := range c.sent[s] {
			for _, seg := range p.crypto {
				c.cryptoPend[s] = append(c.cryptoPend[s], seg)
			}
			for _, r := range p.stream {
				c.requeueStreamSeg(r)
			}
		}
		c.sent[s] = nil
	}
}

// requeueStreamSeg pushes an unacknowledged STREAM segment back into its
// stream's pending queue.
func (c *Conn) requeueStreamSeg(r streamRef) {
	c.smu.Lock()
	defer c.smu.Unlock()
	if r.s == nil || r.s.removed {
		return
	}
	r.s.pending = append(r.s.pending, segQ{off: r.off, data: r.data, fin: r.fin})
}

// ---- packet processing ----

func (c *Conn) processDatagram(d []byte) {
	c.lastRecv = time.Now()
	for len(d) > 0 {
		hdr, err := parsePacketHeader(d, len(c.localCID))
		if err != nil {
			return // garbage or unsupported (VN/Retry share encodings)
		}
		var space int
		var end int
		if hdr.Long {
			switch hdr.Type {
			case pktTypeRetry:
				c.fail(errors.New("quic: server sent a Retry packet (stateless address validation): milestone not implemented"))
				return
			case pktTypeInitial:
				space = lvlInitial
			case pktTypeHandshake:
				space = lvlHandshake
			default:
				return // 0-RTT or unknown
			}
			end = hdr.PNOff + hdr.PayloadLen
			if len(c.peerCID) == 0 && len(hdr.SCID) > 0 {
				c.peerCID = append([]byte(nil), hdr.SCID...)
			}
		} else {
			space = lvl1RTT
			end = len(d)
		}
		keys := c.readKeys[space]
		if keys == nil {
			return // not yet available
		}
		pkt := d[:end]
		pn, payload, err := keys.openPacket(pkt, hdr.PNOff, c.largestRecv(space))
		if err != nil {
			// Possible stateless reset on 1-RTT.
			if space == lvl1RTT && len(d) >= 21 && c.tpPeer != nil && c.tpPeer.HasStatelessResetToken {
				var tok [16]byte
				copy(tok[:], d[len(d)-16:])
				if tok == c.tpPeer.StatelessResetToken {
					c.fail(errors.New("quic: received stateless reset from server"))
					return
				}
			}
			return // undecryptable; drop
		}
		c.noteRecvPN(space, pn)
		c.handleFrames(space, payload)
		if hdr.Long {
			d = d[end:]
		} else {
			d = nil
		}
	}
}

func (c *Conn) largestRecv(space int) uint64 {
	if c.hasRecv[space] {
		return c.largestRecvPN[space]
	}
	return 0
}

func (c *Conn) noteRecvPN(space int, pn uint64) {
	if !c.hasRecv[space] || pn > c.largestRecvPN[space] {
		c.largestRecvPN[space] = pn
	}
	c.hasRecv[space] = true
	c.acks[space].add(pn)
}

func (c *Conn) handleFrames(space int, payload []byte) {
	err := ParseFrames(payload, func(f Frame) {
		switch f.Type & 0xff {
		case framePadding, framePing:
		case frameAck, frameAck | 0x01:
			c.handleAck(space, &f)
		case frameCrypto:
			if run := c.cryptoRecv[space].push(f.Offset, f.Data); run != nil {
				c.pendingCrypto[space] = append(c.pendingCrypto[space], run...)
			}
		case frameStreamBase & 0xf8:
			c.handleStreamFrame(&f)
		case frameMaxData:
			c.updateSendMaxData(f.MaxStreamsVal)
		case frameMaxStreamData:
			c.updateSendStreamData(f.StreamID, f.MaxStreamsVal)
		case frameMaxStreamsBidi, frameMaxStreamsUni:
			c.smu.Lock()
			if f.MaxStreamsUni {
				c.peerMaxUni = f.MaxStreamsVal
			} else {
				c.peerMaxBidi = f.MaxStreamsVal
			}
			c.smu.Unlock()
			c.notifyWaiters()
		case frameDataBlocked, frameStreamDataBlo, frameStreamsBlocked, frameStreamsBlocked | 0x01, frameRetireConnID:
			// Peer flow-control probes: acknowledged by our ACKs, no action.
		case frameNewConnectionI:
			// Accepted but not rotated (milestone: connection ID rotation).
		case frameNewToken:
		case framePathChallenge:
			c.pathRespP = append(c.pathRespP, f.Challenge)
		case framePathResponse:
		case frameCloseConn, frameCloseApp:
			what := "transport"
			if f.AppError {
				what = "application"
			}
			c.fail(fmt.Errorf("quic: server closed connection (%s error %d): %s", what, f.ErrCode, f.Reason))
		case frameHandshakeDone:
			c.markHandshakeDone()
		case frameDatagram, frameDatagram | 0x01:
			dg := append([]byte(nil), f.Datagram...)
			select {
			case c.dgCh <- dg:
			default: // queue full: datagrams are unreliable by design
			}
		default:
		}
	})
	if err != nil {
		// Malformed frames in a decrypted packet: protocol violation.
		c.fail(fmt.Errorf("quic: %w", err))
	}
}

func (c *Conn) handleAck(space int, f *Frame) {
	if f.LargestAck > c.largestAcked {
		c.largestAcked = f.LargestAck
		c.rtoTries = 0
		c.rtoCur = initialRTO
	}
	acked := func(pn uint64) bool {
		for _, r := range f.AckRanges {
			if pn >= r[0] && pn <= r[1] {
				return true
			}
		}
		return false
	}
	kept := c.sent[space][:0]
	for _, p := range c.sent[space] {
		if acked(p.pn) {
			for _, seg := range p.crypto {
				seg.acked = true
			}
			for _, r := range p.stream {
				c.releaseStreamAck(r)
			}
		} else {
			kept = append(kept, p)
		}
	}
	c.sent[space] = kept
}

func (c *Conn) releaseStreamAck(r streamRef) {
	c.smu.Lock()
	defer c.smu.Unlock()
	if r.s == nil || r.s.removed {
		return
	}
	r.s.fcInFlight -= uint64(r.n)
	c.fcInFlight -= uint64(r.n)
	if r.fin && r.off+uint64(r.n) == r.s.wNext && !r.s.finAcked {
		r.s.finAcked = true
	}
	c.notifyWaiters()
}

// ---- TLS event pump ----

func (c *Conn) drainTLSEvents() {
	for {
		e := c.tls.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			return
		}
		switch e.Kind {
		case tls.QUICSetWriteSecret:
			if s := spaceOf(e.Level); s >= 0 {
				k, err := newProtectionKeys(append([]byte(nil), e.Data...), e.Suite)
				if err != nil {
					c.fail(err)
					return
				}
				c.writeKeys[s] = k
			}
		case tls.QUICSetReadSecret:
			s := spaceOf(e.Level)
			if s < 0 {
				continue // 0-RTT unused
			}
			k, err := newProtectionKeys(append([]byte(nil), e.Data...), e.Suite)
			if err != nil {
				c.fail(err)
				return
			}
			c.readKeys[s] = k
			if s > c.expectedCryptoLevel {
				c.expectedCryptoLevel = s
			}
		case tls.QUICWriteData:
			s := spaceOf(e.Level)
			if s >= 0 {
				off := c.cryptoSent[s]
				c.cryptoPend[s] = append(c.cryptoPend[s], &cryptoSeg{off: off, data: append([]byte(nil), e.Data...)})
				c.cryptoSent[s] += uint64(len(e.Data))
			}
		case tls.QUICTransportParameters:
			tp, err := ParseTransportParams(e.Data)
			if err != nil {
				c.fail(fmt.Errorf("quic: bad peer transport parameters: %w", err))
				return
			}
			c.acceptTransportParams(tp)
		case tls.QUICHandshakeDone:
			c.markHandshakeDone()
		case tls.QUICTransportParametersRequired:
			c.fail(errors.New("quic: transport parameters required but not provided"))
			return
		case tls.QUICRejectedEarlyData:
		}
	}
}

func spaceOf(l tls.QUICEncryptionLevel) int {
	switch l {
	case tls.QUICEncryptionLevelInitial:
		return lvlInitial
	case tls.QUICEncryptionLevelHandshake:
		return lvlHandshake
	case tls.QUICEncryptionLevelApplication, tls.QUICEncryptionLevelEarly:
		return lvl1RTT
	}
	return -1
}

func tlsLevelOf(space int) tls.QUICEncryptionLevel {
	switch space {
	case lvlInitial:
		return tls.QUICEncryptionLevelInitial
	case lvlHandshake:
		return tls.QUICEncryptionLevelHandshake
	default:
		return tls.QUICEncryptionLevelApplication
	}
}

func (c *Conn) acceptTransportParams(tp *TransportParams) {
	c.smu.Lock()
	c.tpPeer = tp
	c.fcMax = tp.InitialMaxData
	c.peerMaxBidi = tp.InitialMaxStreamsBidi
	c.peerMaxUni = tp.InitialMaxStreamsUni
	if len(tp.InitialSourceConnectionID) > 0 {
		c.peerCID = append([]byte(nil), tp.InitialSourceConnectionID...)
	}
	c.smu.Unlock()
	c.notifyWaiters()
}

func (c *Conn) markHandshakeDone() {
	c.handshakeOnce.Do(func() { close(c.handshakeCh) })
}

func (c *Conn) handshakeDone() bool {
	select {
	case <-c.handshakeCh:
		return true
	default:
		return false
	}
}

// feedCryptoAll delivers contiguous CRYPTO data to the TLS engine at the
// level it currently expects.
func (c *Conn) feedCryptoAll() {
	for {
		lvl := c.expectedCryptoLevel
		if len(c.pendingCrypto[lvl]) == 0 {
			return
		}
		data := c.pendingCrypto[lvl]
		c.pendingCrypto[lvl] = nil
		if err := c.tls.HandleData(tlsLevelOf(lvl), data); err != nil {
			c.fail(fmt.Errorf("quic: tls handshake: %w", err))
			return
		}
		c.drainTLSEvents()
		if c.expectedCryptoLevel != lvl {
			continue // data for the next level may already be buffered
		}
	}
}

// ---- sending ----

// flush builds and sends packets until no queued work remains.
func (c *Conn) flush() error {
	for i := 0; i < 16; i++ {
		sentAny := false
		for space := lvl1RTT; space >= lvlInitial; space-- {
			if c.writeKeys[space] == nil {
				continue
			}
			col := c.collectFrames(space)
			if len(col.buf) == 0 {
				continue
			}
			if err := c.sendPacket(space, col); err != nil {
				return err
			}
			sentAny = true
		}
		if !sentAny {
			return nil
		}
	}
	return nil
}

type collected struct {
	buf     []byte
	crypto  []*cryptoSeg
	streams []streamRef
	pnLen   int
}

func (c *Conn) collectFrames(space int) *collected {
	col := &collected{}
	budget := maxDatagramSize - 64
	// ACK for this space.
	if c.acks[space].needSend {
		col.buf = AppendAck(col.buf, c.acks[space].ranges(), 0)
		c.acks[space].needSend = false
		budget -= 8
	}
	// CRYPTO data at this level.
	for len(c.cryptoPend[space]) > 0 && budget > 32 {
		seg := c.cryptoPend[space][0]
		n := len(seg.data)
		if n > budget {
			n = budget
			c.cryptoPend[space][0] = &cryptoSeg{off: seg.off + uint64(n), data: append([]byte(nil), seg.data[n:]...)}
		} else {
			c.cryptoPend[space] = c.cryptoPend[space][1:]
		}
		part := seg.data[:n]
		col.buf = AppendCrypto(col.buf, seg.off, part)
		col.crypto = append(col.crypto, &cryptoSeg{off: seg.off, data: part})
		budget -= n + 4
	}
	if space == lvl1RTT {
		// Stream data.
		c.smu.Lock()
		for _, s := range c.streams {
			for len(s.pending) > 0 && budget > 32 && c.fcInFlight < c.fcMax && s.fcInFlight < s.fcMax {
				sg := s.pending[0]
				n := len(sg.data)
				if n > budget {
					n = budget
					s.pending[0] = segQ{off: sg.off + uint64(n), data: append([]byte(nil), sg.data[n:]...), fin: sg.fin}
				} else {
					s.pending = s.pending[1:]
				}
				part := sg.data[:n]
				fin := sg.fin && n == len(sg.data)
				col.buf = AppendStream(col.buf, s.id, sg.off, part, fin)
				col.streams = append(col.streams, streamRef{s: s, off: sg.off, n: n, fin: fin})
				s.fcInFlight += uint64(n)
				c.fcInFlight += uint64(n)
				budget -= n + 8
			}
		}
		c.smu.Unlock()
		// Datagrams.
		for len(c.dgOut) > 0 && budget > 32 {
			dg := c.dgOut[0]
			c.dgOut = c.dgOut[1:]
			col.buf = AppendDatagramFrame(col.buf, dg)
			budget -= len(dg) + 4
		}
		// Flow-control updates towards the peer.
		if c.maxDataPend {
			c.smu.Lock()
			adv := c.recvAdvertised
			c.smu.Unlock()
			col.buf = AppendMaxData(col.buf, adv)
			c.maxDataPend = false
		}
		for _, u := range c.maxStreamDataPend {
			col.buf = AppendMaxStreamData(col.buf, u.id, u.v)
		}
		c.maxStreamDataPend = nil
	}
	if c.pingPend {
		col.buf = AppendPing(col.buf)
		c.pingPend = false
	}
	for len(c.pathRespP) > 0 && budget > 16 {
		col.buf = AppendPathResponse(col.buf, c.pathRespP[0])
		c.pathRespP = c.pathRespP[1:]
	}
	return col
}

func (c *Conn) sendPacket(space int, col *collected) error {
	pn := c.sendPN[space]
	c.sendPN[space]++
	pnLen := PacketNumberLength(pn, c.largestAcked)
	var hdr []byte
	var pnOff int
	switch space {
	case lvlInitial:
		pad := 0
		hdrLen := 9 + len(c.origDCID) + len(c.localCID) + 3 // fixed fields + 2B length
		if min := maxDatagramSize - (hdrLen + pnLen + 16); min > len(col.buf) {
			pad = min - len(col.buf)
		}
		if pad > 0 {
			col.buf = AppendPadding(col.buf, pad)
		}
		hdr, pnOff = buildLongHeader(pktTypeInitial, c.origDCID, c.localCID, nil, len(col.buf), pnLen)
	case lvlHandshake:
		hdr, pnOff = buildLongHeader(pktTypeHandshake, c.peerCID, c.localCID, nil, len(col.buf), pnLen)
	default:
		hdr, pnOff = buildShortHeader(c.peerCID, pnLen)
	}
	pkt := c.writeKeys[space].sealPacket(nil, hdr, pnOff, pn, col.buf)
	if _, err := c.pc.WriteTo(pkt, c.raddr); err != nil {
		return fmt.Errorf("quic: udp write: %w", err)
	}
	c.lastSend = time.Now()
	if len(col.crypto) > 0 || len(col.streams) > 0 {
		c.sent[space] = append(c.sent[space], &sentPacket{
			pn: pn, level: space, at: time.Now(),
			crypto: col.crypto, stream: col.streams,
		})
	}
	return nil
}

func (c *Conn) sendCloseFrame(app bool) {
	if c.writeKeys[lvlInitial] == nil {
		return
	}
	col := &collected{}
	var reason string
	if c.err != nil && !errors.Is(c.err, ErrClosed) {
		reason = c.err.Error()
		if len(reason) > 200 {
			reason = reason[:200]
		}
	}
	col.buf = AppendConnectionClose(col.buf, 0, 0, reason, app)
	for space := lvl1RTT; space >= lvlInitial; space-- {
		if c.writeKeys[space] == nil {
			continue
		}
		if err := c.sendPacket(space, col); err == nil {
			return
		}
	}
}

// ---- streams ----

type segQ struct {
	off  uint64
	data []byte
	fin  bool
}

// Stream is a QUIC bidirectional or unidirectional stream.
type Stream struct {
	id     uint64
	uni    bool
	peer   bool
	c      *Conn
	removed bool

	// read side
	readBuf  []byte
	recvHoles map[uint64][]byte
	recvFinAt uint64 // uint64 max until FIN seen
	readErr  error

	// write side
	pending    []segQ
	wNext      uint64
	fcMax      uint64
	fcInFlight uint64
	finQueued  bool
	finAcked   bool
	writeErr   error
	recvAdvertised uint64
}

func (s *Stream) ID() uint64  { return s.id }
func (s *Stream) IsUni() bool { return s.uni }

// Read reads stream data, returning io.EOF once the peer's FIN is consumed.
func (s *Stream) Read(p []byte) (int, error) {
	c := s.c
	c.smu.Lock()
	defer c.smu.Unlock()
	for {
		if len(s.readBuf) > 0 {
			n := copy(p, s.readBuf)
			s.readBuf = s.readBuf[n:]
			c.recvConsumed += uint64(n)
			// Window updates at the 50% mark.
			if c.recvConsumed >= c.recvAdvertised-recvWindow/2 {
				c.maxDataPend = true
				c.recvAdvertised = c.recvConsumed + recvWindow
			}
			if uint64(len(s.readBuf)) == 0 && s.readBase()+recvWindow/2 >= s.recvAdvertisedStream {
				s.recvAdvertisedStream = s.readBase() + recvWindow
				c.maxStreamDataPend = append(c.maxStreamDataPend, msdUpdate{id: s.id, v: s.recvAdvertisedStream})
			}
			c.notifyWaitersLocked()
			return n, nil
		}
		if s.readErr != nil {
			return 0, s.readErr
		}
		if s.recvFin {
			return 0, io.EOF
		}
		ch := c.waitChanLocked()
		c.smu.Unlock()
		select {
		case <-ch:
		case <-c.closeSignal():
		}
		c.smu.Lock()
		if c.isDead() {
			return 0, c.errorOr(ErrClosed)
		}
	}
}

// Write writes data to the stream, respecting peer flow control.
func (s *Stream) Write(p []byte) (int, error) {
	if s.uni && s.peer {
		return 0, ErrStreamReadOnly
	}
	c := s.c
	c.smu.Lock()
	defer c.smu.Unlock()
	written := 0
	for written < len(p) {
		if s.writeErr != nil {
			return written, s.writeErr
		}
		if s.finQueued {
			return written, errors.New("quic: write after close")
		}
		for (s.fcInFlight >= s.fcMax || c.fcInFlight >= c.fcMax) && s.writeErr == nil {
			ch := c.waitChanLocked()
			c.smu.Unlock()
			select {
			case <-ch:
			case <-c.closeSignal():
			}
			c.smu.Lock()
			if c.isDead() {
				return written, c.errorOr(ErrClosed)
			}
		}
		if s.writeErr != nil {
			return written, s.writeErr
		}
		n := len(p) - written
		if m := int(s.fcMax - s.fcInFlight); n > m {
			n = m
		}
		if m := int(c.fcMax - c.fcInFlight); n > m {
			n = m
		}
		if n > maxFrameData {
			n = maxFrameData
		}
		data := append([]byte(nil), p[written:written+n]...)
		s.pending = append(s.pending, segQ{off: s.wNext, data: data})
		s.wNext += uint64(n)
		s.fcInFlight += uint64(n)
		c.fcInFlight += uint64(n)
		written += n
		c.kick()
	}
	return written, nil
}

// Close sends FIN and marks the stream closed. Reads by the peer continue
// until it consumes the FIN; local reads drain buffered data.
func (s *Stream) Close() error {
	c := s.c
	c.smu.Lock()
	defer c.smu.Unlock()
	if !s.finQueued && !(s.uni && s.peer) {
		s.finQueued = true
		s.pending = append(s.pending, segQ{off: s.wNext, fin: true})
		c.kick()
	}
	c.notifyWaitersLocked()
	return nil
}

func (s *Stream) handleData(off uint64, data []byte, fin bool) {
	c := s.c
	c.smu.Lock()
	defer c.smu.Unlock()
	base := s.readBase()
	if off < base+uint64(len(s.readBuf)) {
		cut := base + uint64(len(s.readBuf)) - off
		if cut >= uint64(len(data)) {
			data = nil
		} else {
			data = data[cut:]
		}
		off = base + uint64(len(s.readBuf))
	}
	if off == base+uint64(len(s.readBuf)) {
		s.readBuf = append(s.readBuf, data...)
		for {
			nxt, ok := s.recvHoles[base+uint64(len(s.readBuf))]
			if !ok {
				break
			}
			delete(s.recvHoles, base+uint64(len(s.readBuf)))
			s.readBuf = append(s.readBuf, nxt...)
		}
	} else {
		s.recvHoles[off] = append([]byte(nil), data...)
	}
	if fin {
		s.recvFinAt = off + uint64(len(data))
		s.recvFin = true
	}
	c.notifyWaitersLocked()
}

func (s *Stream) readBase() uint64 {
	return s.readBaseOff
}

func (s *Stream) fail(err error) {
	s.readErr = err
	s.writeErr = err
}

// ---- conn stream management ----

func (c *Conn) handleStreamFrame(f *Frame) {
	c.smu.Lock()
	s := c.streams[f.StreamID]
	if s == nil {
		if f.StreamID&0x03 == 0x00 {
			c.smu.Unlock()
			return // our stream, unknown: stale
		}
		s = &Stream{
			id:       f.StreamID,
			uni:      f.StreamID&0x02 != 0,
			peer:     true,
			c:        c,
			recvHoles: map[uint64][]byte{},
			recvFinAt: ^uint64(0),
		}
		c.streams[f.StreamID] = s
		if s.uni {
			select {
			case c.uniAccept <- s:
			default:
			}
		}
	}
	c.smu.Unlock()
	s.handleData(f.Offset, f.Data, f.Fin)
}

func (c *Conn) updateSendMaxData(v uint64) {
	c.smu.Lock()
	if v > c.fcMax {
		c.fcMax = v
	}
	c.smu.Unlock()
	c.notifyWaiters()
}

func (c *Conn) updateSendStreamData(id, v uint64) {
	c.smu.Lock()
	if s := c.streams[id]; s != nil && v > s.fcMax {
		s.fcMax = v
	}
	c.smu.Unlock()
	c.notifyWaiters()
}

// ---- public API ----

// OpenStream opens a new bidirectional stream (client-initiated, IDs 0+4n),
// blocking until the peer's transport parameters grant stream credit.
func (c *Conn) OpenStream(ctx context.Context) (*Stream, error) {
	return c.openStream(ctx, false)
}

// OpenUniStream opens a new unidirectional stream (client-initiated).
func (c *Conn) OpenUniStream(ctx context.Context) (*Stream, error) {
	return c.openStream(ctx, true)
}

func (c *Conn) openStream(ctx context.Context, uni bool) (*Stream, error) {
	c.smu.Lock()
	defer c.smu.Unlock()
	for {
		if c.tpPeer == nil {
			if err := c.waitErrLocked(ctx); err != nil {
				return nil, err
			}
			continue
		}
		limit := c.peerMaxBidi
		if uni {
			limit = c.peerMaxUni
		}
		opened := &c.bidiOpened
		if uni {
			opened = &c.uniOpened
		}
		if *opened < limit {
			var id uint64
			if uni {
				id = 2 + 4*c.uniOpened
				c.uniOpened++
			} else {
				id = 0 + 4*c.bidiOpened
				c.bidiOpened++
			}
			s := &Stream{
				id: id, uni: uni, c: c,
				recvHoles: map[uint64][]byte{},
				recvFinAt: ^uint64(0),
				recvAdvertisedStream: recvWindow,
				fcMax:     c.tpPeer.InitialMaxStreamDataBidiRemote,
			}
			if uni {
				s.fcMax = c.tpPeer.InitialMaxStreamDataUni
				s.recvAdvertisedStream = 0 // no reverse direction
			}
			c.streams[id] = s
			return s, nil
		}
		if err := c.waitErrLocked(ctx); err != nil {
			return nil, err
		}
	}
}

// AcceptUniStream returns the next server-initiated unidirectional stream.
func (c *Conn) AcceptUniStream(ctx context.Context) (*Stream, error) {
	select {
	case s := <-c.uniAccept:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closeSignal():
		return nil, c.errorOr(ErrClosed)
	}
}

// SendDatagram sends an RFC 9221 datagram.
func (c *Conn) SendDatagram(b []byte) error {
	c.smu.Lock()
	defer c.smu.Unlock()
	tp := c.tpPeer
	if tp == nil || tp.MaxDatagramFrameSize == 0 {
		return ErrDatagramNoSupport
	}
	if uint64(len(b))+8 > tp.MaxDatagramFrameSize {
		return fmt.Errorf("quic: datagram too large for peer's max_datagram_frame_size")
	}
	if c.writeKeys[lvl1RTT] == nil {
		return errors.New("quic: 1-RTT keys not yet available")
	}
	c.dgOut = append(c.dgOut, append([]byte(nil), b...))
	c.kick()
	return nil
}

// RecvDatagram blocks for the next received datagram payload.
func (c *Conn) RecvDatagram(ctx context.Context) ([]byte, error) {
	select {
	case b := <-c.dgCh:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closeSignal():
		return nil, c.errorOr(ErrClosed)
	}
}

// ConnectionState returns the TLS connection state (cipher suite, ALPN...).
func (c *Conn) ConnectionState() tls.ConnectionState {
	if c.tls == nil {
		return tls.ConnectionState{}
	}
	return c.tls.ConnectionState()
}

// HandshakeComplete reports whether the handshake has finished.
func (c *Conn) HandshakeComplete() bool { return c.handshakeDone() }

// Close gracefully closes the connection (sends CONNECTION_CLOSE) and stops
// the event loops. The underlying PacketConn is NOT closed.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.err == nil {
		c.err = ErrClosed
	}
	c.graceful = true
	c.mu.Unlock()
	c.kick()
	select {
	case <-c.closeCh:
	case <-time.After(time.Second):
	}
	return nil
}

// ---- lifecycle helpers ----

func (c *Conn) kick() {
	select {
	case c.kickCh <- struct{}{}:
	default:
	}
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	graceful := c.graceful
	c.mu.Unlock()
	if !graceful {
		c.sendCloseFrame(false)
	}
	c.finish()
}

func (c *Conn) finish() {
	c.closeOnce.Do(func() {
		c.smu.Lock()
		for _, s := range c.streams {
			if s.readErr == nil {
				s.readErr = c.errorOr(ErrClosed)
			}
			if s.writeErr == nil {
				s.writeErr = c.errorOr(ErrClosed)
			}
		}
		c.notifyWaitersLocked()
		c.smu.Unlock()
		if c.tls != nil {
			c.tls.Close()
		}
		close(c.closeCh)
		c.markHandshakeDone() // unblock Dial on failure
	})
}

func (c *Conn) isDead() bool {
	select {
	case <-c.closeCh:
		return true
	default:
		return false
	}
}

func (c *Conn) errorOr(def error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil && !errors.Is(c.err, ErrClosed) {
		return c.err
	}
	return def
}

func (c *Conn) notifyWaitersLocked() {
	for _, ch := range c.waiters {
		close(ch)
	}
	c.waiters = nil
}

func (c *Conn) notifyWaiters() {
	c.smu.Lock()
	c.notifyWaitersLocked()
	c.smu.Unlock()
}

func (c *Conn) waitChanLocked() <-chan struct{} {
	ch := make(chan struct{})
	c.waiters = append(c.waiters, ch)
	return ch
}

// waitErrLocked blocks until state changes, ctx cancellation or connection
// death. Callers must hold smu.
func (c *Conn) waitErrLocked(ctx context.Context) error {
	ch := c.waitChanLocked()
	c.smu.Unlock()
	select {
	case <-ch:
	case <-ctx.Done():
	case <-c.closeSignal():
	}
	c.smu.Lock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.isDead() {
		return c.errorOr(ErrClosed)
	}
	return nil
}

// readLoop pumps UDP datagrams into the run loop.
func (c *Conn) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, _, err := c.pc.ReadFrom(buf)
		if err != nil {
			close(c.rawIn)
			return
		}
		d := make([]byte, n)
		copy(d, buf[:n])
		select {
		case c.rawIn <- d:
		case <-c.closeSignal():
			return
		}
	}
}

// rawIn is initialized here to avoid a constructor cycle.
var _ = func() bool { return true }

// StreamConn adapts a Stream to net.Conn with placeholder addresses.
func StreamConn(s *Stream) net.Conn {
	return &streamConn{Stream: s}
}

type streamConn struct{ *Stream }

func (sc *streamConn) LocalAddr() net.Addr  { return pseudoAddr{t: "quic-local"} }
func (sc *streamConn) RemoteAddr() net.Addr { return pseudoAddr{t: "quic-remote"} }
func (sc *streamConn) SetDeadline(t time.Time) error      { return nil }
func (sc *streamConn) SetReadDeadline(t time.Time) error  { return nil }
func (sc *streamConn) SetWriteDeadline(t time.Time) error { return nil }

type pseudoAddr struct{ t string }

func (p pseudoAddr) Network() string { return "quic" }
func (p pseudoAddr) String() string  { return p.t }
