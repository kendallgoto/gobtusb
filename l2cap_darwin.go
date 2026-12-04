package gobtusb

/*
#cgo LDFLAGS: -framework Foundation -framework CoreBluetooth
#include "l2cap_darwin.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
	"unsafe"

	"github.com/tinygo-org/cbgo"
)

// l2capPollInterval is how long Read and Write wait before checking the
// channel's streams again when no data or space is available. The streams are
// polled rather than read blocking so that no goroutine is ever stuck inside
// CoreBluetooth when the channel is closed.
const l2capPollInterval = 2 * time.Millisecond

var _ L2CAPOpener = (*coreBluetoothDevice)(nil)

// cbgo.Peripheral wraps the CBPeripheral pointer in an unexported field, and
// the shim needs the pointer itself. This fails to compile if the struct ever
// stops being exactly that one pointer.
var _ = [1]struct{}{}[unsafe.Sizeof(cbgo.Peripheral{})-unsafe.Sizeof(unsafe.Pointer(nil))]

func peripheralPtr(p cbgo.Peripheral) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

// l2capOpened is the result of an openL2CAPChannel: call.
type l2capOpened struct {
	ch  unsafe.Pointer // retained CBL2CAPChannel, or nil on error
	psm uint16
	err error
}

// l2capPending holds the waiter for each peripheral with an open in flight,
// keyed by CBPeripheral pointer. CoreBluetooth reports the result per
// peripheral, so only one open at a time is allowed on each.
var (
	l2capMu      sync.Mutex
	l2capPending = map[unsafe.Pointer]chan l2capOpened{}
)

//export gobtusbDidOpenL2CAPChannel
func gobtusbDidOpenL2CAPChannel(prph, ch unsafe.Pointer, psm C.uint16_t, errMsg *C.char) {
	r := l2capOpened{ch: ch, psm: uint16(psm)}
	if errMsg != nil {
		r.err = errors.New(C.GoString(errMsg))
	}
	l2capMu.Lock()
	waiter := l2capPending[prph]
	delete(l2capPending, prph)
	l2capMu.Unlock()
	if waiter == nil {
		// Nobody is waiting (the open timed out): don't leak the channel.
		if ch != nil {
			C.gobtusb_l2cap_close(ch)
		}
		return
	}
	waiter <- r
}

// OpenL2CAP opens an L2CAP connection-oriented channel to psm.
func (d *coreBluetoothDevice) OpenL2CAP(ctx context.Context, psm uint16) (L2CAPChannel, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cbOpTimeout)
		defer cancel()
	}
	prph := peripheralPtr(d.prph)
	waiter := make(chan l2capOpened, 1)
	l2capMu.Lock()
	if l2capPending[prph] != nil {
		l2capMu.Unlock()
		return nil, errors.New("an L2CAP open is already in progress on this peripheral")
	}
	l2capPending[prph] = waiter
	l2capMu.Unlock()
	abandon := func() {
		l2capMu.Lock()
		if l2capPending[prph] == waiter {
			delete(l2capPending, prph)
		}
		l2capMu.Unlock()
	}

	if C.gobtusb_l2cap_open(prph, C.uint16_t(psm)) != 0 {
		abandon()
		return nil, errors.New("open L2CAP channel: peripheral has no delegate")
	}
	select {
	case r := <-waiter:
		if r.err != nil {
			return nil, fmt.Errorf("open L2CAP channel to PSM %#04x: %w", psm, r.err)
		}
		return &coreBluetoothL2CAPChannel{dev: d, ch: r.ch, psm: r.psm, closed: make(chan struct{})}, nil
	case <-d.disc:
		abandon()
		return nil, ErrNotConnected
	case <-ctx.Done():
		abandon()
		// A result that still arrives finds no waiter and is closed.
		return nil, fmt.Errorf("open L2CAP channel to PSM %#04x: %w", psm, ctx.Err())
	}
}

// coreBluetoothL2CAPChannel is an open CBL2CAPChannel, read and written through
// its NSStreams.
type coreBluetoothL2CAPChannel struct {
	dev *coreBluetoothDevice
	psm uint16

	mu     sync.RWMutex   // held (read) across each stream call; Close takes it to release ch
	ch     unsafe.Pointer // retained CBL2CAPChannel; nil once closed
	closed chan struct{}
	once   sync.Once
}

func (c *coreBluetoothL2CAPChannel) PSM() uint16 { return c.psm }

func (c *coreBluetoothL2CAPChannel) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return c.poll(func(ch unsafe.Pointer) C.long {
		return C.gobtusb_l2cap_read(ch, unsafe.Pointer(&p[0]), C.long(len(p)))
	})
}

func (c *coreBluetoothL2CAPChannel) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		rest := p[written:]
		n, err := c.poll(func(ch unsafe.Pointer) C.long {
			return C.gobtusb_l2cap_write(ch, unsafe.Pointer(&rest[0]), C.long(len(rest)))
		})
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// poll calls op until it moves some bytes, the stream ends or fails, the
// channel is closed, or the peripheral disconnects.
func (c *coreBluetoothL2CAPChannel) poll(op func(unsafe.Pointer) C.long) (int, error) {
	t := time.NewTimer(l2capPollInterval)
	defer t.Stop()
	for {
		c.mu.RLock()
		if c.ch == nil {
			c.mu.RUnlock()
			return 0, io.ErrClosedPipe
		}
		n := op(c.ch)
		c.mu.RUnlock()
		switch {
		case n > 0:
			return int(n), nil
		case n == -1:
			return 0, io.EOF
		case n < -1:
			return 0, errors.New("L2CAP channel stream error")
		}
		t.Reset(l2capPollInterval)
		select {
		case <-t.C:
		case <-c.closed:
			return 0, io.ErrClosedPipe
		case <-c.dev.disc:
			return 0, ErrNotConnected
		}
	}
}

func (c *coreBluetoothL2CAPChannel) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.mu.Lock()
		C.gobtusb_l2cap_close(c.ch)
		c.ch = nil
		c.mu.Unlock()
	})
	return nil
}
