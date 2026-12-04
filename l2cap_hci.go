package gobtusb

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/kendallgoto/gobtusb/internal/hci"
)

// What this host offers to receive on an L2CAP channel (3.A.10.1).
const (
	// l2capRxMTU is the largest SDU the peer may send. Received data is
	// handed to Read frame by frame rather than buffered a whole SDU at a
	// time, so no SDU is too large; every value of the 16-bit SDU length is
	// acceptable.
	l2capRxMTU = 65535

	// l2capRxMPS is the largest K-frame payload the peer may send. With the
	// 4-byte L2CAP header it fills one link-layer packet at the maximum data
	// length (251), as hostRxMTU does for ATT.
	l2capRxMPS = 247

	// l2capRxCredits is how many K-frames the peer may have outstanding. The
	// peer's credits are topped up as Read consumes data, so this is also the
	// most that is buffered for a slow reader: l2capRxCredits × l2capRxMPS
	// bytes.
	l2capRxCredits = 64
)

// l2capOpenTimeout is how long OpenL2CAP waits for the peer to answer a
// connection request when the caller's context has no deadline.
const l2capOpenTimeout = 10 * time.Second

var _ L2CAPOpener = (*hciDevice)(nil)

// OpenL2CAP opens an LE credit-based connection-oriented channel to psm. If
// the peer refuses it for lack of security, the link is paired (or encrypted
// with an existing bond) and the request retried once, as for GATT requests.
//
// Each Write is sent as one SDU if it fits the peer's MTU, and split across
// several otherwise. Read does not preserve the peer's SDU boundaries.
func (d *hciDevice) OpenL2CAP(ctx context.Context, psm uint16) (L2CAPChannel, error) {
	c, err := d.l2cap.open(ctx, psm)
	if err != nil {
		return nil, fmt.Errorf("open L2CAP channel to PSM %#04x: %w", psm, err)
	}
	return c, nil
}

// l2capLink is what L2CAP channels need from a connection.
type l2capLink struct {
	send      func(cid uint16, pdu []byte) error // sends one L2CAP frame
	secure    func() error                       // pairs or encrypts the link
	encrypted func() bool
	logf      func(format string, args ...any) // optional trace
}

// l2capRefused is a connection request the peer answered with a failure.
type l2capRefused struct{ result uint16 }

func (e *l2capRefused) Error() string {
	return fmt.Sprintf("refused by peer: %s (result %#04x)", hci.LECreditResultName(e.result), e.result)
}

// needsSecurity reports whether securing the link could change the answer.
func (e *l2capRefused) needsSecurity() bool {
	switch e.result {
	case hci.LECreditInsufficientAuthentication, hci.LECreditInsufficientEncKeySize, hci.LECreditInsufficientEncryption:
		return true
	}
	return false
}

// l2capMux runs a connection's LE credit-based channels (3.A.10.1): it opens
// them over the signaling channel and routes inbound signaling and data to
// them. Inbound traffic arrives on the adapter's ACL reader, which must not be
// blocked; nothing here waits on the peer from that goroutine.
type l2capMux struct {
	link l2capLink

	mu       sync.Mutex
	down     error                       // set once the link is gone
	lastID   byte                        // last signaling identifier used
	channels map[uint16]*hciL2CAPChannel // by local CID, from request until the peer has let go of it
	opening  map[byte]*hciL2CAPChannel   // awaiting a connection response, by request identifier
}

func newL2CAPMux(link l2capLink) *l2capMux {
	if link.logf == nil {
		link.logf = func(string, ...any) {}
	}
	return &l2capMux{
		link:     link,
		channels: make(map[uint16]*hciL2CAPChannel),
		opening:  make(map[byte]*hciL2CAPChannel),
	}
}

func (m *l2capMux) open(ctx context.Context, psm uint16) (*hciL2CAPChannel, error) {
	c, err := m.connect(ctx, psm)
	var refused *l2capRefused
	if errors.As(err, &refused) && refused.needsSecurity() && !m.link.encrypted() {
		m.link.logf("L2CAP: channel to PSM %#04x refused (%s); securing link and retrying", psm, hci.LECreditResultName(refused.result))
		if err := m.link.secure(); err != nil {
			return nil, fmt.Errorf("securing link: %w", err)
		}
		c, err = m.connect(ctx, psm)
	}
	return c, err
}

// connect sends one connection request and waits for the peer's answer.
func (m *l2capMux) connect(ctx context.Context, psm uint16) (*hciL2CAPChannel, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, l2capOpenTimeout)
		defer cancel()
	}
	c, id, err := m.reserve(psm)
	if err != nil {
		return nil, err
	}
	req := hci.LECreditConnRequest(id, psm, c.scid, l2capRxMTU, l2capRxMPS, l2capRxCredits)
	if err := m.link.send(hci.CIDLESignal, req); err != nil {
		m.forget(c, id)
		return nil, err
	}
	select {
	case err := <-c.opened:
		if err != nil {
			return nil, err
		}
		m.link.logf("L2CAP: channel to PSM %#04x open: CID %#04x (peer's %#04x), peer MTU %d, MPS %d, %d credits", psm, c.scid, c.dcid, c.txMTU, c.txMPS, c.txCredits)
		return c, nil
	case <-c.done: // the link dropped
		return nil, c.err
	case <-ctx.Done():
		// The peer may yet answer, or have just done so: end ensures a
		// channel it opened is disconnected either way.
		c.end(ctx.Err())
		return nil, ctx.Err()
	}
}

// reserve allocates a local CID and a request identifier for a new channel.
func (m *l2capMux) reserve(psm uint16) (*hciL2CAPChannel, byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down != nil {
		return nil, 0, m.down
	}
	for cid := uint16(hci.CIDDynamicFirst); cid <= hci.CIDDynamicLast; cid++ {
		if m.channels[cid] != nil {
			continue
		}
		c := &hciL2CAPChannel{
			mux:       m,
			psm:       psm,
			scid:      cid,
			rxCredits: l2capRxCredits,
			opened:    make(chan error, 1),
			done:      make(chan struct{}),
			rxReady:   make(chan struct{}, 1),
			txReady:   make(chan struct{}, 1),
		}
		id := m.nextIDLocked()
		m.channels[cid] = c
		m.opening[id] = c
		return c, id, nil
	}
	return nil, 0, errors.New("no free channel IDs")
}

// nextIDLocked returns a signaling identifier (never zero) that no pending
// connection request is using. m.mu must be held.
func (m *l2capMux) nextIDLocked() byte {
	for {
		m.lastID++
		if m.lastID != 0 && m.opening[m.lastID] == nil {
			return m.lastID
		}
	}
}

func (m *l2capMux) nextID() byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nextIDLocked()
}

// forget drops a channel whose connection request was never sent.
func (m *l2capMux) forget(c *hciL2CAPChannel, id byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.channels, c.scid)
	delete(m.opening, id)
}

// release frees a channel's CID once the peer no longer uses the channel.
func (m *l2capMux) release(c *hciL2CAPChannel) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.channels[c.scid] == c {
		delete(m.channels, c.scid)
	}
}

// disconnect asks the peer to close c. Its CID stays reserved until the peer
// confirms, as frames for it may still be on their way.
func (m *l2capMux) disconnect(c *hciL2CAPChannel) {
	_ = m.link.send(hci.CIDLESignal, hci.DisconnectionRequest(m.nextID(), c.dcid, c.scid))
}

// shutdown ends every channel when the link drops.
func (m *l2capMux) shutdown(err error) {
	m.mu.Lock()
	m.down = err
	channels := m.channels
	m.channels, m.opening = map[uint16]*hciL2CAPChannel{}, map[byte]*hciL2CAPChannel{}
	m.mu.Unlock()
	for _, c := range channels {
		c.finish(err)
	}
}

// handleData routes a frame received on a dynamic channel.
func (m *l2capMux) handleData(cid uint16, payload []byte) {
	m.mu.Lock()
	c := m.channels[cid]
	m.mu.Unlock()
	if c != nil {
		c.receive(payload)
	}
}

// handleSignal handles a command received on the LE signaling channel, other
// than those the adapter handles for the link itself.
func (m *l2capMux) handleSignal(pdu []byte) {
	sig, err := hci.ParseSignal(pdu)
	if err != nil {
		return
	}
	switch sig.Code {
	case hci.SigLECreditConnResponse:
		m.handleConnResponse(sig)

	case hci.SigCommandReject:
		// The peer did not understand a request: for a connection request, it
		// does not support these channels at all.
		if c := m.takeOpening(sig.ID); c != nil {
			m.release(c)
			c.opened <- errors.New("peer rejected the request: it does not support LE credit-based channels")
		}

	case hci.SigFlowControlCredit:
		if f, ok := sig.Fields(2); ok {
			if c := m.byRemoteCID(f[0]); c != nil {
				c.addCredits(int(f[1]))
			}
		}

	case hci.SigDisconnectionRequest:
		f, ok := sig.Fields(2)
		if !ok {
			return
		}
		dcid, scid := f[0], f[1] // our endpoint, the peer's
		m.mu.Lock()
		c := m.channels[dcid]
		m.mu.Unlock()
		if c == nil || !c.isPeer(scid) {
			_ = m.link.send(hci.CIDLESignal, hci.CommandReject(sig.ID, hci.RejectInvalidCID, dcid, scid))
			return
		}
		m.link.logf("L2CAP: channel %#04x (PSM %#04x) closed by peer", c.scid, c.psm)
		c.finish(io.EOF)
		m.release(c)
		_ = m.link.send(hci.CIDLESignal, hci.DisconnectionResponse(sig.ID, dcid, scid))

	case hci.SigDisconnectionResponse:
		// The peer has let go of a channel we closed.
		if f, ok := sig.Fields(2); ok {
			dcid, scid := f[0], f[1] // the peer's endpoint, ours
			m.mu.Lock()
			c := m.channels[scid]
			m.mu.Unlock()
			if c != nil && c.isPeer(dcid) && c.ended() {
				m.release(c)
			}
		}

	case hci.SigLECreditConnRequest:
		// We run no L2CAP servers for the peer to connect to.
		_ = m.link.send(hci.CIDLESignal, hci.LECreditConnResponse(sig.ID, 0, 0, 0, 0, hci.LECreditSPSMNotSupported))

	case hci.SigConnParamUpdateResponse, hci.SigCreditConnResponse, hci.SigCreditReconfigResponse:
		// Responses to requests we never send.

	default:
		_ = m.link.send(hci.CIDLESignal, hci.CommandReject(sig.ID, hci.RejectNotUnderstood))
	}
}

// handleConnResponse completes the connection request a response answers.
func (m *l2capMux) handleConnResponse(sig hci.Signal) {
	c := m.takeOpening(sig.ID)
	if c == nil {
		return
	}
	f, ok := sig.Fields(5)
	if !ok {
		m.release(c)
		c.opened <- errors.New("malformed connection response")
		return
	}
	dcid, mtu, mps, credits, result := f[0], f[1], f[2], f[3], f[4]
	if result != hci.LECreditSuccess {
		m.release(c)
		c.opened <- &l2capRefused{result}
		return
	}
	if dcid < hci.CIDDynamicFirst || dcid > hci.CIDDynamicLast || mtu < hci.LECreditMinMTU ||
		mps < hci.LECreditMinMPS || mps > hci.LECreditMaxMPS || m.byRemoteCID(dcid) != nil {
		// Not a channel we can use. The peer believes it is open, though.
		m.release(c)
		_ = m.link.send(hci.CIDLESignal, hci.DisconnectionRequest(m.nextID(), dcid, c.scid))
		c.opened <- fmt.Errorf("peer answered with invalid parameters (CID %#04x, MTU %d, MPS %d)", dcid, mtu, mps)
		return
	}
	if !c.opens(dcid, int(mtu), int(mps), int(credits)) {
		// Nobody is waiting for the channel any more; close it again.
		m.disconnect(c)
		return
	}
	c.opened <- nil
}

// takeOpening returns the channel whose connection request has identifier id,
// which then no longer awaits a response.
func (m *l2capMux) takeOpening(id byte) *hciL2CAPChannel {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.opening[id]
	delete(m.opening, id)
	return c
}

// byRemoteCID returns the channel whose endpoint at the peer is cid.
func (m *l2capMux) byRemoteCID(cid uint16) *hciL2CAPChannel {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.channels {
		if c.isPeer(cid) {
			return c
		}
	}
	return nil
}

// hciL2CAPChannel is an LE credit-based channel. Data moves in K-frames, each
// costing its sender one credit granted by the receiver; the first K-frame of
// an SDU starts with the SDU's length (3.A.3.4).
type hciL2CAPChannel struct {
	mux  *l2capMux
	psm  uint16
	scid uint16 // our endpoint

	opened chan error // the outcome of the connection request

	wmu sync.Mutex // serializes Write, keeping each SDU's frames together

	mu        sync.Mutex
	open      bool   // the peer accepted the channel; the fields below are set
	dcid      uint16 // the peer's endpoint
	txMTU     int    // largest SDU the peer accepts
	txMPS     int    // largest K-frame payload the peer accepts
	txCredits int    // K-frames we may send
	rxCredits int    // K-frames the peer may send
	rxSDU     int    // bytes of the SDU being received still to come
	rx        []byte // received data not yet read
	err       error  // why the channel ended; set when done is closed

	done             chan struct{} // closed when the channel ends, for any reason
	rxReady, txReady chan struct{} // wake Read (data arrived) and Write (credits arrived)
}

func (c *hciL2CAPChannel) PSM() uint16 { return c.psm }

// opens records the peer's side of the channel from its connection response.
// It reports false if the channel was given up on while the request was out.
func (c *hciL2CAPChannel) opens(dcid uint16, mtu, mps, credits int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open, c.dcid, c.txMTU, c.txMPS, c.txCredits = true, dcid, mtu, mps, credits
	return c.err == nil
}

// isPeer reports whether cid is the channel's endpoint at the peer.
func (c *hciL2CAPChannel) isPeer(cid uint16) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.open && c.dcid == cid
}

func (c *hciL2CAPChannel) ended() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err != nil
}

// finish ends the channel with err, unblocking Read and Write, unless it has
// ended already. It reports whether the peer still has the channel open.
func (c *hciL2CAPChannel) finish(err error) (atPeer bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return false
	}
	c.err = err
	close(c.done)
	return c.open
}

// end ends the channel with err and has the peer close its side.
func (c *hciL2CAPChannel) end(err error) {
	if c.finish(err) {
		c.mux.disconnect(c)
	}
}

// Close closes the channel. Pending and later Reads and Writes fail with
// [io.ErrClosedPipe]; received data not yet read is discarded.
func (c *hciL2CAPChannel) Close() error {
	c.end(io.ErrClosedPipe)
	c.mu.Lock()
	if c.err == io.ErrClosedPipe {
		c.rx = nil
	}
	c.mu.Unlock()
	return nil
}

// Read returns data the peer has sent, blocking until there is some. Once the
// channel has ended and everything received has been read, it returns
// [io.EOF] if the peer closed the channel, and the reason otherwise.
func (c *hciL2CAPChannel) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if len(c.rx) > 0 {
			n := copy(p, c.rx)
			if c.rx = c.rx[n:]; len(c.rx) == 0 {
				c.rx = nil
			}
			grant := c.grantLocked()
			c.mu.Unlock()
			c.sendCredits(grant)
			return n, nil
		}
		err := c.err
		c.mu.Unlock()
		if err != nil {
			return 0, err
		}
		select {
		case <-c.rxReady:
		case <-c.done:
		}
	}
}

// grantLocked returns how many credits to give the peer now, having counted
// them as given. The peer is kept in credits for as much as the receive
// buffer has room for, in batches: a credit per frame read would double the
// packets on the air. c.mu must be held.
func (c *hciL2CAPChannel) grantLocked() int {
	if c.err != nil {
		return 0
	}
	room := (l2capRxCredits*l2capRxMPS - len(c.rx)) / l2capRxMPS
	n := room - c.rxCredits
	if n < l2capRxCredits/2 {
		return 0
	}
	c.rxCredits += n
	return n
}

func (c *hciL2CAPChannel) sendCredits(n int) {
	if n > 0 {
		_ = c.mux.link.send(hci.CIDLESignal, hci.FlowControlCredit(c.mux.nextID(), c.scid, uint16(n)))
	}
}

// receive handles an inbound K-frame.
func (c *hciL2CAPChannel) receive(payload []byte) {
	c.mu.Lock()
	if !c.open || c.err != nil {
		c.mu.Unlock()
		return
	}
	var violation string
	switch {
	case c.rxCredits == 0:
		violation = "sent a frame without credit"
	case len(payload) > l2capRxMPS:
		violation = fmt.Sprintf("sent a %d-byte frame, over the MPS of %d", len(payload), l2capRxMPS)
	case c.rxSDU == 0 && len(payload) < 2:
		violation = "sent a frame too short to start an SDU"
	}
	if violation == "" {
		c.rxCredits--
		if c.rxSDU == 0 {
			c.rxSDU = int(binary.LittleEndian.Uint16(payload))
			payload = payload[2:]
		}
		if len(payload) > c.rxSDU {
			violation = "sent more data than the SDU's length"
		}
	}
	if violation != "" {
		c.mu.Unlock()
		c.mux.link.logf("L2CAP: channel %#04x (PSM %#04x): peer %s; closing", c.scid, c.psm, violation)
		c.end(fmt.Errorf("L2CAP channel closed: peer %s", violation))
		return
	}
	c.rxSDU -= len(payload)
	c.rx = append(c.rx, payload...)
	grant := c.grantLocked()
	c.mu.Unlock()

	wake(c.rxReady)
	c.sendCredits(grant)
}

// addCredits handles a Flow Control Credit Indication from the peer.
func (c *hciL2CAPChannel) addCredits(n int) {
	c.mu.Lock()
	c.txCredits += n
	over := c.txCredits > hci.LECreditMaxCredits
	c.mu.Unlock()
	if over {
		c.end(errors.New("L2CAP channel closed: peer granted more credits than a channel can hold"))
		return
	}
	wake(c.txReady)
}

// Write sends p, blocking while the peer has no credits for it. It is sent as
// one SDU if it fits the peer's MTU, and as several otherwise.
func (c *hciL2CAPChannel) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	for written < len(p) {
		sdu := p[written:min(written+c.txMTU, len(p))]
		// The SDU's length goes ahead of its data in the first K-frame.
		frame := binary.LittleEndian.AppendUint16(make([]byte, 0, min(2+len(sdu), c.txMPS)), uint16(len(sdu)))
		for {
			n := min(len(sdu), c.txMPS-len(frame))
			frame = append(frame, sdu[:n]...)
			if err := c.takeCredit(); err != nil {
				return written, err
			}
			if err := c.mux.link.send(c.dcid, frame); err != nil {
				return written, err
			}
			written += n
			if sdu = sdu[n:]; len(sdu) == 0 {
				break
			}
			frame = frame[:0]
		}
	}
	return written, nil
}

// takeCredit waits for a credit to send one K-frame with.
func (c *hciL2CAPChannel) takeCredit() error {
	for {
		c.mu.Lock()
		err, ok := c.err, c.txCredits > 0
		if err == nil && ok {
			c.txCredits--
		}
		c.mu.Unlock()
		switch {
		case err == io.EOF: // closed by the peer: nothing more can be written
			return io.ErrClosedPipe
		case err != nil:
			return err
		case ok:
			return nil
		}
		select {
		case <-c.txReady:
		case <-c.done:
		}
	}
}

// wake signals a channel's waiter, if it has not been signalled already.
func wake(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
