package gobtusb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/kendallgoto/gobtusb/internal/hci"
)

const (
	testPSM     = 0x0080
	testPeerCID = 0x0055 // the peer's endpoint of the channels it accepts
)

type l2capFrame struct {
	cid uint16
	pdu []byte
}

// l2capTestPeer plays the peripheral end of a link's L2CAP channels: it
// collects the frames the host sends, and the test answers them by hand.
type l2capTestPeer struct {
	t         *testing.T
	mux       *l2capMux
	sent      chan l2capFrame
	encrypted bool
	secured   int // times the host secured the link
}

func newL2CAPTestPeer(t *testing.T) *l2capTestPeer {
	p := &l2capTestPeer{t: t, sent: make(chan l2capFrame, 1024)}
	p.mux = newL2CAPMux(l2capLink{
		send: func(cid uint16, pdu []byte) error {
			p.sent <- l2capFrame{cid, slices.Clone(pdu)}
			return nil
		},
		secure:    func() error { p.secured++; p.encrypted = true; return nil },
		encrypted: func() bool { return p.encrypted },
	})
	return p
}

// next returns the next frame the host sent.
func (p *l2capTestPeer) next() l2capFrame {
	p.t.Helper()
	select {
	case f := <-p.sent:
		return f
	case <-time.After(2 * time.Second):
		p.t.Fatal("host sent nothing")
		panic("unreachable")
	}
}

// quiet checks that the host sends nothing for a moment.
func (p *l2capTestPeer) quiet() {
	p.t.Helper()
	select {
	case f := <-p.sent:
		p.t.Fatalf("host sent %x on CID %#04x; expected nothing", f.pdu, f.cid)
	case <-time.After(30 * time.Millisecond):
	}
}

// signal returns the host's next frame, which must be signaling command code,
// along with its fields.
func (p *l2capTestPeer) signal(code byte, fields int) (hci.Signal, []uint16) {
	p.t.Helper()
	f := p.next()
	sig, err := hci.ParseSignal(f.pdu)
	if f.cid != hci.CIDLESignal || err != nil || sig.Code != code {
		p.t.Fatalf("host sent %x on CID %#04x; want signaling command %#02x", f.pdu, f.cid, code)
	}
	v, ok := sig.Fields(fields)
	if !ok {
		p.t.Fatalf("signaling command %x is too short", f.pdu)
	}
	return sig, v
}

type l2capOpenResult struct {
	c   *hciL2CAPChannel
	err error
}

// dial starts opening a channel from the host.
func (p *l2capTestPeer) dial(ctx context.Context) <-chan l2capOpenResult {
	res := make(chan l2capOpenResult, 1)
	go func() {
		c, err := p.mux.open(ctx, testPSM)
		res <- l2capOpenResult{c, err}
	}()
	return res
}

// open opens a channel from the host, the peer accepting it with the given
// parameters as its channel testPeerCID.
func (p *l2capTestPeer) open(mtu, mps, credits uint16) *hciL2CAPChannel {
	p.t.Helper()
	return p.openAs(testPeerCID, mtu, mps, credits)
}

func (p *l2capTestPeer) openAs(cid, mtu, mps, credits uint16) *hciL2CAPChannel {
	p.t.Helper()
	res := p.dial(context.Background())
	sig, _ := p.signal(hci.SigLECreditConnRequest, 5)
	p.mux.handleSignal(hci.LECreditConnResponse(sig.ID, cid, mtu, mps, credits, hci.LECreditSuccess))
	r := <-res
	if r.err != nil {
		p.t.Fatal(r.err)
	}
	return r.c
}

// sendSDU sends the host an SDU in K-frames carrying at most mps bytes each.
func (p *l2capTestPeer) sendSDU(c *hciL2CAPChannel, sdu []byte, mps int) {
	frame := binary.LittleEndian.AppendUint16(nil, uint16(len(sdu)))
	for {
		n := min(len(sdu), mps-len(frame))
		p.mux.handleData(c.scid, append(frame, sdu[:n]...))
		if sdu = sdu[n:]; len(sdu) == 0 {
			return
		}
		frame = nil
	}
}

func testData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 7)
	}
	return b
}

func TestL2CAPOpenAndWrite(t *testing.T) {
	p := newL2CAPTestPeer(t)
	res := p.dial(context.Background())
	sig, req := p.signal(hci.SigLECreditConnRequest, 5)
	scid := req[1]
	if !slices.Equal(req, []uint16{testPSM, scid, l2capRxMTU, l2capRxMPS, l2capRxCredits}) || scid < hci.CIDDynamicFirst || scid > hci.CIDDynamicLast {
		t.Fatalf("connection request fields %#04x", req)
	}
	// A small MTU and MPS, and credits for only part of the first SDU.
	const mtu, mps = 100, 23
	p.mux.handleSignal(hci.LECreditConnResponse(sig.ID, testPeerCID, mtu, mps, 3, hci.LECreditSuccess))
	r := <-res
	if r.err != nil {
		t.Fatal(r.err)
	}
	c := r.c
	if c.PSM() != testPSM {
		t.Errorf("PSM() = %#04x", c.PSM())
	}

	data := testData(250) // three SDUs: 100, 100 and 50 bytes
	wrote := make(chan error, 1)
	go func() {
		n, err := c.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		wrote <- err
	}()

	var frames [][]byte
	recv := func(n int) {
		t.Helper()
		for range n {
			f := p.next()
			if f.cid != testPeerCID || len(f.pdu) > mps {
				t.Fatalf("host sent %d bytes on CID %#04x; want a K-frame of at most %d on %#04x", len(f.pdu), f.cid, mps, testPeerCID)
			}
			frames = append(frames, f.pdu)
		}
	}
	recv(3)
	p.quiet() // out of credits
	p.mux.handleSignal(hci.FlowControlCredit(1, testPeerCID, 2))
	recv(2)
	p.quiet()
	p.mux.handleSignal(hci.FlowControlCredit(2, testPeerCID, 100))
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	recv(len(p.sent))

	// Reassemble the SDUs from the frames.
	var sdus [][]byte
	for len(frames) > 0 {
		want := int(binary.LittleEndian.Uint16(frames[0]))
		sdu := frames[0][2:]
		for frames = frames[1:]; len(sdu) < want && len(frames) > 0; frames = frames[1:] {
			sdu = append(sdu, frames[0]...)
		}
		if len(sdu) != want {
			t.Fatalf("SDU of %d bytes announced as %d", len(sdu), want)
		}
		sdus = append(sdus, sdu)
	}
	if len(sdus) != 3 || len(sdus[0]) != mtu || len(sdus[1]) != mtu || !bytes.Equal(slices.Concat(sdus...), data) {
		t.Errorf("received %d SDUs, %d bytes in all", len(sdus), len(slices.Concat(sdus...)))
	}
}

func TestL2CAPRead(t *testing.T) {
	p := newL2CAPTestPeer(t)
	c := p.open(512, 100, 10)

	// The peer sends as fast as its credits allow, relying on the host to
	// return them as the data is read.
	data := testData(40 * l2capRxCredits * l2capRxMPS / 10) // four receive windows
	read := make(chan []byte, 1)
	go func() {
		buf := make([]byte, len(data))
		n, _ := io.ReadFull(c, buf)
		read <- buf[:n]
	}()
	credits := l2capRxCredits
	for sdu := range slices.Chunk(data, 1000) {
		frame := binary.LittleEndian.AppendUint16(nil, uint16(len(sdu)))
		for len(sdu) > 0 {
			for credits == 0 {
				_, f := p.signal(hci.SigFlowControlCredit, 2)
				if f[0] != c.scid || f[1] == 0 {
					t.Fatalf("credits %d granted to CID %#04x", f[1], f[0])
				}
				credits += int(f[1])
			}
			n := min(len(sdu), l2capRxMPS-len(frame))
			p.mux.handleData(c.scid, append(frame, sdu[:n]...))
			credits--
			sdu, frame = sdu[n:], nil
		}
	}
	if got := <-read; !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes, want the %d sent", len(got), len(data))
	}
}

// A peer is never given more credits than there is room to buffer what it
// would send, and is disconnected if it sends without them.
func TestL2CAPReceiveWindow(t *testing.T) {
	p := newL2CAPTestPeer(t)
	c := p.open(512, 100, 10)

	frame := append([]byte{l2capRxMPS - 2, 0}, testData(l2capRxMPS-2)...) // an SDU filling one frame
	for range l2capRxCredits {
		p.mux.handleData(c.scid, frame)
	}
	p.quiet() // nobody is reading: no more credits

	// Reading half the window makes room, and the peer hears of it.
	if _, err := io.ReadFull(c, make([]byte, l2capRxCredits/2*l2capRxMPS)); err != nil {
		t.Fatal(err)
	}
	if _, f := p.signal(hci.SigFlowControlCredit, 2); f[0] != c.scid || f[1] != l2capRxCredits/2 {
		t.Fatalf("granted %d credits to CID %#04x, want %d", f[1], f[0], l2capRxCredits/2)
	}
	for range l2capRxCredits / 2 {
		p.mux.handleData(c.scid, frame)
	}
	p.quiet()

	// One frame more than the peer has credit for ends the channel. What was
	// received properly can still be read.
	p.mux.handleData(c.scid, frame)
	if _, f := p.signal(hci.SigDisconnectionRequest, 2); f[0] != testPeerCID || f[1] != c.scid {
		t.Fatalf("disconnection request for CIDs %#04x", f)
	}
	const received, read = (l2capRxCredits + l2capRxCredits/2) * (l2capRxMPS - 2), l2capRxCredits / 2 * l2capRxMPS
	rest, err := io.ReadAll(c)
	if err == nil || len(rest) != received-read {
		t.Errorf("read %d more bytes, error %v", len(rest), err)
	}
}

func TestL2CAPOpenSecuresLink(t *testing.T) {
	p := newL2CAPTestPeer(t)
	res := p.dial(context.Background())
	sig, first := p.signal(hci.SigLECreditConnRequest, 5)
	p.mux.handleSignal(hci.LECreditConnResponse(sig.ID, 0, 0, 0, 0, hci.LECreditInsufficientEncryption))

	// The host secures the link and asks again, reusing the refused CID.
	sig, second := p.signal(hci.SigLECreditConnRequest, 5)
	if p.secured != 1 || !slices.Equal(first, second) {
		t.Fatalf("secured %d times; requests %#04x and %#04x", p.secured, first, second)
	}
	p.mux.handleSignal(hci.LECreditConnResponse(sig.ID, testPeerCID, 64, 64, 1, hci.LECreditSuccess))
	if r := <-res; r.err != nil {
		t.Fatal(r.err)
	}

	// On a link that is already encrypted there is nothing more to try.
	res = p.dial(context.Background())
	sig, _ = p.signal(hci.SigLECreditConnRequest, 5)
	p.mux.handleSignal(hci.LECreditConnResponse(sig.ID, 0, 0, 0, 0, hci.LECreditInsufficientAuthentication))
	var refused *l2capRefused
	if r := <-res; !errors.As(r.err, &refused) || refused.result != hci.LECreditInsufficientAuthentication || p.secured != 1 {
		t.Fatalf("open: %v (secured %d times)", r.err, p.secured)
	}
}

func TestL2CAPOpenRefused(t *testing.T) {
	p := newL2CAPTestPeer(t)

	res := p.dial(context.Background())
	sig, _ := p.signal(hci.SigLECreditConnRequest, 5)
	p.mux.handleSignal(hci.LECreditConnResponse(sig.ID, 0, 0, 0, 0, hci.LECreditSPSMNotSupported))
	var refused *l2capRefused
	if r := <-res; !errors.As(r.err, &refused) || refused.result != hci.LECreditSPSMNotSupported || p.secured != 0 {
		t.Errorf("open: %v (secured %d times)", r.err, p.secured)
	}

	// A peer without LE credit-based channels rejects the command itself.
	res = p.dial(context.Background())
	sig, _ = p.signal(hci.SigLECreditConnRequest, 5)
	p.mux.handleSignal(hci.CommandReject(sig.ID, hci.RejectNotUnderstood))
	if r := <-res; r.err == nil {
		t.Error("open succeeded after a Command Reject")
	}

	// An accepted channel must have usable parameters.
	res = p.dial(context.Background())
	sig, req := p.signal(hci.SigLECreditConnRequest, 5)
	p.mux.handleSignal(hci.LECreditConnResponse(sig.ID, testPeerCID, 64, 10, 1, hci.LECreditSuccess))
	if r := <-res; r.err == nil {
		t.Error("open succeeded with an MPS of 10")
	}
	if _, f := p.signal(hci.SigDisconnectionRequest, 2); f[0] != testPeerCID || f[1] != req[1] {
		t.Errorf("disconnection request for CIDs %#04x", f)
	}
}

// A response to a request the caller has stopped waiting for must not leave
// the peer with an open channel.
func TestL2CAPOpenAbandoned(t *testing.T) {
	p := newL2CAPTestPeer(t)
	ctx, cancel := context.WithCancel(context.Background())
	res := p.dial(ctx)
	sig, req := p.signal(hci.SigLECreditConnRequest, 5)
	cancel()
	if r := <-res; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("open: %v", r.err)
	}
	p.mux.handleSignal(hci.LECreditConnResponse(sig.ID, testPeerCID, 64, 64, 1, hci.LECreditSuccess))
	sig, f := p.signal(hci.SigDisconnectionRequest, 2)
	if f[0] != testPeerCID || f[1] != req[1] {
		t.Fatalf("disconnection request for CIDs %#04x", f)
	}

	// The CID is not reused until the peer has confirmed.
	c := p.openAs(testPeerCID+1, 64, 64, 1)
	if c.scid == req[1] {
		t.Errorf("CID %#04x reused while the peer still had it", c.scid)
	}
	p.mux.handleSignal(hci.DisconnectionResponse(sig.ID, f[0], f[1]))
	res = p.dial(context.Background())
	if _, again := p.signal(hci.SigLECreditConnRequest, 5); again[1] != req[1] {
		t.Errorf("next channel got CID %#04x, want the freed %#04x", again[1], req[1])
	}
}

func TestL2CAPClose(t *testing.T) {
	p := newL2CAPTestPeer(t)
	c := p.open(64, 64, 0)
	p.sendSDU(c, []byte("unread"), l2capRxMPS)

	// Close unblocks a Write waiting for credits, and tells the peer.
	wrote := make(chan error, 1)
	go func() {
		_, err := c.Write([]byte("x"))
		wrote <- err
	}()
	p.quiet()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != io.ErrClosedPipe {
		t.Errorf("Write on a closed channel: %v", err)
	}
	if _, err := c.Read(make([]byte, 16)); err != io.ErrClosedPipe {
		t.Errorf("Read on a closed channel: %v", err)
	}
	if _, f := p.signal(hci.SigDisconnectionRequest, 2); f[0] != testPeerCID || f[1] != c.scid {
		t.Errorf("disconnection request for CIDs %#04x", f)
	}
	if c.Close() != nil {
		t.Error("second Close failed")
	}
	p.mux.handleData(c.scid, []byte{1, 0, 'x'}) // still in flight when we closed
	p.quiet()
}

func TestL2CAPClosedByPeer(t *testing.T) {
	p := newL2CAPTestPeer(t)
	c := p.open(64, 64, 5)
	p.sendSDU(c, []byte("last words"), 8)
	p.mux.handleSignal(hci.DisconnectionRequest(9, c.scid, testPeerCID))
	if sig, f := p.signal(hci.SigDisconnectionResponse, 2); sig.ID != 9 || f[0] != c.scid || f[1] != testPeerCID {
		t.Fatalf("disconnection response %d for CIDs %#04x", sig.ID, f)
	}

	if got, err := io.ReadAll(c); err != nil || string(got) != "last words" {
		t.Errorf("read %q, %v", got, err)
	}
	if _, err := c.Write([]byte("x")); err != io.ErrClosedPipe {
		t.Errorf("Write after the peer closed: %v", err)
	}
	c.Close()
	p.quiet() // the peer has already let go of the channel
}

func TestL2CAPLinkDrop(t *testing.T) {
	p := newL2CAPTestPeer(t)
	c := p.open(64, 64, 0)
	errs := make(chan error, 3)
	go func() {
		_, err := c.Read(make([]byte, 1))
		errs <- err
	}()
	go func() {
		_, err := c.Write([]byte("x"))
		errs <- err
	}()
	opening := p.dial(context.Background())
	p.signal(hci.SigLECreditConnRequest, 5)

	p.mux.shutdown(ErrNotConnected)
	for range 2 {
		if err := <-errs; err != ErrNotConnected {
			t.Errorf("blocked call returned %v", err)
		}
	}
	if r := <-opening; r.err != ErrNotConnected {
		t.Errorf("open in progress: %v", r.err)
	}
	if _, err := p.mux.open(context.Background(), testPSM); err != ErrNotConnected {
		t.Errorf("open after the link dropped: %v", err)
	}
	c.Close()
	p.quiet()
}

// Signaling a central has no use for is still answered, so the peer is not
// left waiting.
func TestL2CAPSignalingRejects(t *testing.T) {
	p := newL2CAPTestPeer(t)

	p.mux.handleSignal(hci.LECreditConnRequest(3, testPSM, testPeerCID, 64, 64, 1))
	if sig, f := p.signal(hci.SigLECreditConnResponse, 5); sig.ID != 3 || f[4] != hci.LECreditSPSMNotSupported {
		t.Errorf("connection response %d: %#04x", sig.ID, f)
	}

	p.mux.handleSignal(hci.DisconnectionRequest(4, 0x0040, testPeerCID))
	if sig, f := p.signal(hci.SigCommandReject, 3); sig.ID != 4 || !slices.Equal(f, []uint16{hci.RejectInvalidCID, 0x0040, testPeerCID}) {
		t.Errorf("reject %d: %#04x", sig.ID, f)
	}

	p.mux.handleSignal([]byte{0x17, 5, 2, 0, 0x80, 0x00}) // an enhanced credit-based connection request
	if sig, f := p.signal(hci.SigCommandReject, 1); sig.ID != 5 || f[0] != hci.RejectNotUnderstood {
		t.Errorf("reject %d: %#04x", sig.ID, f)
	}
}
