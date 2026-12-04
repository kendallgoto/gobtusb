#import <Foundation/Foundation.h>
#import <CoreBluetooth/CoreBluetooth.h>
#import <objc/runtime.h>

#include "l2cap_darwin.h"
#include "_cgo_export.h"

// didOpenL2CAPChannel is added to the class of cbgo's peripheral delegate,
// which does not implement peripheral:didOpenL2CAPChannel:error:. It hands Go
// a retained channel (or NULL and an error message).
static void
didOpenL2CAPChannel(id self, SEL _cmd, CBPeripheral *prph, CBL2CAPChannel *chan, NSError *err)
{
    if (err != nil || chan == nil) {
        const char *msg = err != nil ? err.localizedDescription.UTF8String : "no channel";
        gobtusbDidOpenL2CAPChannel(prph, NULL, 0, (char *)msg);
        return;
    }
    [chan retain];
    [chan.inputStream open];
    [chan.outputStream open];
    gobtusbDidOpenL2CAPChannel(prph, chan, chan.PSM, NULL);
}

int
gobtusb_l2cap_open(void *prph, uint16_t psm)
{
    CBPeripheral *p = (CBPeripheral *)prph;
    id dlg = p.delegate;
    if (dlg == nil) {
        return -1;
    }
    SEL sel = @selector(peripheral:didOpenL2CAPChannel:error:);
    if (![dlg respondsToSelector:sel]) {
        class_addMethod(object_getClass(dlg), sel, (IMP)didOpenL2CAPChannel, "v@:@@@");
    }
    // CoreBluetooth notes which optional methods a delegate implements when the
    // delegate is set, so set it again for it to see the one just added.
    p.delegate = dlg;
    [p openL2CAPChannel:psm];
    return 0;
}

long
gobtusb_l2cap_read(void *chan, void *buf, long n)
{
    @autoreleasepool {
        NSInputStream *in = ((CBL2CAPChannel *)chan).inputStream;
        switch (in.streamStatus) {
        case NSStreamStatusAtEnd:
        case NSStreamStatusClosed:
            return -1;
        case NSStreamStatusError:
            return -2;
        default:
            break;
        }
        if (!in.hasBytesAvailable) {
            return 0;
        }
        NSInteger r = [in read:(uint8_t *)buf maxLength:(NSUInteger)n];
        if (r == 0) {
            return -1;
        }
        return r < 0 ? -2 : (long)r;
    }
}

long
gobtusb_l2cap_write(void *chan, const void *buf, long n)
{
    @autoreleasepool {
        NSOutputStream *out = ((CBL2CAPChannel *)chan).outputStream;
        switch (out.streamStatus) {
        case NSStreamStatusAtEnd:
        case NSStreamStatusClosed:
            return -1;
        case NSStreamStatusError:
            return -2;
        default:
            break;
        }
        if (!out.hasSpaceAvailable) {
            return 0;
        }
        NSInteger r = [out write:(const uint8_t *)buf maxLength:(NSUInteger)n];
        if (r == 0) {
            return -1;
        }
        return r < 0 ? -2 : (long)r;
    }
}

void
gobtusb_l2cap_close(void *chan)
{
    CBL2CAPChannel *c = (CBL2CAPChannel *)chan;
    [c.inputStream close];
    [c.outputStream close];
    [c release];
}
