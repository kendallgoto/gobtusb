// L2CAP connection-oriented channels on CoreBluetooth. cbgo does not bind
// openL2CAPChannel: or its delegate callback, so this shim does, on the
// CBPeripheral cbgo already manages. Implemented in l2cap_darwin.m (manual
// retain/release, like cbgo).

#include <stdint.h>

// gobtusb_l2cap_open asks CoreBluetooth to open a channel to psm on prph. The
// result arrives through gobtusbDidOpenL2CAPChannel. It returns 0, or -1 if
// prph has no delegate to receive the result.
int gobtusb_l2cap_open(void *prph, uint16_t psm);

// gobtusb_l2cap_read reads up to n bytes from the channel without blocking. It
// returns the number of bytes read, 0 if none are available yet, -1 at the end
// of the stream, or -2 on a stream error.
long gobtusb_l2cap_read(void *chan, void *buf, long n);

// gobtusb_l2cap_write writes up to n bytes to the channel without blocking,
// with the same return values as gobtusb_l2cap_read (0: no space yet).
long gobtusb_l2cap_write(void *chan, const void *buf, long n);

// gobtusb_l2cap_close closes the channel's streams and releases it; the channel
// closes once CoreBluetooth drops its last reference.
void gobtusb_l2cap_close(void *chan);
