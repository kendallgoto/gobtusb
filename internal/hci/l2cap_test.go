package hci

import (
	"bytes"
	"slices"
	"testing"
)

func TestSignalEncoding(t *testing.T) {
	req := LECreditConnRequest(0x01, 0x0080, 0x0040, 65535, 247, 64)
	want := []byte{0x14, 0x01, 0x0A, 0x00, 0x80, 0x00, 0x40, 0x00, 0xFF, 0xFF, 0xF7, 0x00, 0x40, 0x00}
	if !bytes.Equal(req, want) {
		t.Errorf("LECreditConnRequest = %x, want %x", req, want)
	}
	if got := ConnParamUpdateResponse(0x07, 0); !bytes.Equal(got, []byte{0x13, 0x07, 0x02, 0x00, 0x00, 0x00}) {
		t.Errorf("ConnParamUpdateResponse = %x", got)
	}
	if got := CommandReject(0x02, RejectInvalidCID, 0x0040, 0x0041); !bytes.Equal(got, []byte{0x01, 0x02, 0x06, 0x00, 0x02, 0x00, 0x40, 0x00, 0x41, 0x00}) {
		t.Errorf("CommandReject = %x", got)
	}

	sig, err := ParseSignal(LECreditConnResponse(0x01, 0x0041, 512, 100, 10, LECreditSuccess))
	if err != nil || sig.Code != SigLECreditConnResponse || sig.ID != 0x01 {
		t.Fatalf("ParseSignal = %+v, %v", sig, err)
	}
	if f, ok := sig.Fields(5); !ok || !slices.Equal(f, []uint16{0x0041, 512, 100, 10, 0}) {
		t.Errorf("Fields = %v, %v", f, ok)
	}
	if _, ok := sig.Fields(6); ok {
		t.Error("Fields(6) succeeded on a five-field command")
	}
	// The length field must agree with the frame.
	for _, bad := range [][]byte{nil, {0x15, 0x01, 0x00}, {0x15, 0x01, 0x04, 0x00, 0x41, 0x00}} {
		if _, err := ParseSignal(bad); err == nil {
			t.Errorf("ParseSignal(%x) succeeded", bad)
		}
	}
}
