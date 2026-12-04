package hci

import "encoding/binary"

// L2CAP channel identifiers (3.A.2.1)
const (
	CIDATT      = 0x0004
	CIDLESignal = 0x0005
	CIDSecurity = 0x0006

	// Dynamically allocated channels on an LE link.
	CIDDynamicFirst = 0x0040
	CIDDynamicLast  = 0x007F
)

// L2CAP LE command codes (3.A.4)
const (
	SigCommandReject           = 0x01
	SigDisconnectionRequest    = 0x06
	SigDisconnectionResponse   = 0x07
	SigConnParamUpdateRequest  = 0x12
	SigConnParamUpdateResponse = 0x13
	SigLECreditConnRequest     = 0x14
	SigLECreditConnResponse    = 0x15
	SigFlowControlCredit       = 0x16
	SigCreditConnResponse      = 0x18 // enhanced credit-based channels: not supported,
	SigCreditReconfigResponse  = 0x1A // named only to tell responses from requests
)

// Command Reject reasons (3.A.4.1)
const (
	RejectNotUnderstood = 0x0000
	RejectInvalidCID    = 0x0002
)

// LE Credit Based Connection Response results (3.A.4.23)
const (
	LECreditSuccess                    = 0x0000
	LECreditSPSMNotSupported           = 0x0002
	LECreditInsufficientAuthentication = 0x0005
	LECreditInsufficientEncKeySize     = 0x0007
	LECreditInsufficientEncryption     = 0x0008
)

// Limits of LE credit-based flow control mode (3.A.4.22, 3.A.10.1)
const (
	LECreditMinMTU     = 23
	LECreditMinMPS     = 23
	LECreditMaxMPS     = 65533
	LECreditMaxCredits = 65535
)

// LECreditResultName names an LE Credit Based Connection Response result.
func LECreditResultName(result uint16) string {
	if s, ok := map[uint16]string{
		0x0000: "success",
		0x0002: "SPSM not supported",
		0x0004: "no resources available",
		0x0005: "insufficient authentication",
		0x0006: "insufficient authorization",
		0x0007: "encryption key size too short",
		0x0008: "insufficient encryption",
		0x0009: "invalid source CID",
		0x000A: "source CID already allocated",
		0x000B: "unacceptable parameters",
	}[result]; ok {
		return s
	}
	return "unknown result"
}

// Signal is one command on the LE signaling channel (3.A.4): a C-frame there
// carries exactly one.
type Signal struct {
	Code byte
	ID   byte   // matches a response to its request
	Data []byte // the command's fields
}

// ParseSignal parses the payload of a frame on the LE signaling channel.
func ParseSignal(pdu []byte) (Signal, error) {
	if len(pdu) < 4 || int(binary.LittleEndian.Uint16(pdu[2:4])) != len(pdu)-4 {
		return Signal{}, ErrShortPacket
	}
	return Signal{Code: pdu[0], ID: pdu[1], Data: pdu[4:]}, nil
}

// Fields decodes the command's first n fields, all of which are 16 bits wide
// in the commands used here. It reports false if the command is too short.
func (s Signal) Fields(n int) ([]uint16, bool) {
	if len(s.Data) < 2*n {
		return nil, false
	}
	out := make([]uint16, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint16(s.Data[2*i:])
	}
	return out, true
}

// signal builds a signaling command from its 16-bit fields.
func signal(code, identifier byte, fields ...uint16) []byte {
	p := make([]byte, 4, 4+2*len(fields))
	p[0] = code
	p[1] = identifier
	binary.LittleEndian.PutUint16(p[2:4], uint16(2*len(fields)))
	for _, f := range fields {
		p = binary.LittleEndian.AppendUint16(p, f)
	}
	return p
}

// ConnParamUpdateResponse builds an L2CAP Connection Parameter Update Response
func ConnParamUpdateResponse(identifier byte, result uint16) []byte {
	return signal(SigConnParamUpdateResponse, identifier, result)
}

// CommandReject builds an L2CAP Command Reject Response. For RejectInvalidCID,
// data is the rejected channel's local and remote CID.
func CommandReject(identifier byte, reason uint16, data ...uint16) []byte {
	return signal(SigCommandReject, identifier, append([]uint16{reason}, data...)...)
}

// LECreditConnRequest builds an L2CAP LE Credit Based Connection Request for
// a channel to the peer's server on spsm. scid is the requester's endpoint;
// mtu, mps and credits describe what it is prepared to receive: the largest
// SDU, the largest K-frame payload, and how many K-frames to begin with.
func LECreditConnRequest(identifier byte, spsm, scid, mtu, mps, credits uint16) []byte {
	return signal(SigLECreditConnRequest, identifier, spsm, scid, mtu, mps, credits)
}

// LECreditConnResponse builds an L2CAP LE Credit Based Connection Response,
// the responder's counterpart of the request's fields followed by the result.
func LECreditConnResponse(identifier byte, dcid, mtu, mps, credits, result uint16) []byte {
	return signal(SigLECreditConnResponse, identifier, dcid, mtu, mps, credits, result)
}

// FlowControlCredit builds an L2CAP Flow Control Credit Indication, allowing
// the peer to send credits more K-frames. cid is the sender's own endpoint.
func FlowControlCredit(identifier byte, cid, credits uint16) []byte {
	return signal(SigFlowControlCredit, identifier, cid, credits)
}

// DisconnectionRequest builds an L2CAP Disconnection Request for the channel
// whose endpoint is dcid at the receiver and scid at the sender.
func DisconnectionRequest(identifier byte, dcid, scid uint16) []byte {
	return signal(SigDisconnectionRequest, identifier, dcid, scid)
}

// DisconnectionResponse builds an L2CAP Disconnection Response, echoing the
// request's CIDs.
func DisconnectionResponse(identifier byte, dcid, scid uint16) []byte {
	return signal(SigDisconnectionResponse, identifier, dcid, scid)
}

// ACL packet boundary flags (3.A.3.3.2)
const (
	pbFirstNonFlushable = 0x00 // start of a non-automatically-flushable PDU
	pbContinuing        = 0x01 // continuation fragment
	pbFirstFlushable    = 0x02 // start of an automatically-flushable PDU
)

// EncodeACL frames an L2CAP payload as a single HCI ACL data packet, including
// the leading PacketTypeACLData indicator. Use FragmentACL for fragmentation.
func EncodeACL(handle uint16, cid uint16, payload []byte) []byte {
	out := make([]byte, 9+len(payload))
	out[0] = PacketTypeACLData
	binary.LittleEndian.PutUint16(out[1:3], (handle&0x0FFF)|(pbFirstNonFlushable<<12))
	binary.LittleEndian.PutUint16(out[3:5], uint16(4+len(payload))) // ACL data length
	binary.LittleEndian.PutUint16(out[5:7], uint16(len(payload)))   // L2CAP length
	binary.LittleEndian.PutUint16(out[7:9], cid)                    // L2CAP CID
	copy(out[9:], payload)
	return out
}

// FragmentACL frames an L2CAP payload as one or more HCI ACL data packets,
// fragmented with continuation headers as needed
func FragmentACL(handle uint16, cid uint16, payload []byte, maxData int) [][]byte {
	// The complete L2CAP frame: basic header (length, CID) + payload.
	frame := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint16(frame[0:2], uint16(len(payload)))
	binary.LittleEndian.PutUint16(frame[2:4], cid)
	copy(frame[4:], payload)

	if maxData <= 0 {
		maxData = len(frame)
	}
	var out [][]byte
	pb := uint16(pbFirstNonFlushable)
	for off := 0; off < len(frame); off += maxData {
		chunk := frame[off:min(off+maxData, len(frame))]
		pkt := make([]byte, 5+len(chunk))
		pkt[0] = PacketTypeACLData
		binary.LittleEndian.PutUint16(pkt[1:3], (handle&0x0FFF)|(pb<<12))
		binary.LittleEndian.PutUint16(pkt[3:5], uint16(len(chunk)))
		copy(pkt[5:], chunk)
		out = append(out, pkt)
		pb = pbContinuing
	}
	return out
}

// ACLFragment is a raw HCI ACL data packet before L2CAP reassembly.
type ACLFragment struct {
	Handle uint16
	PB     uint8
	Data   []byte // raw ACL data (a slice of the L2CAP frame)
}

// ParseACLFragment parses an HCI ACL data packet from buf into ACLFragments
func ParseACLFragment(buf []byte) (ACLFragment, error) {
	if len(buf) < 5 || buf[0] != PacketTypeACLData {
		return ACLFragment{}, ErrShortPacket
	}
	hf := binary.LittleEndian.Uint16(buf[1:3])
	aclLen := int(binary.LittleEndian.Uint16(buf[3:5]))
	if len(buf) < 5+aclLen {
		return ACLFragment{}, ErrShortPacket
	}
	return ACLFragment{
		Handle: hf & 0x0FFF,
		PB:     uint8((hf >> 12) & 0x3),
		Data:   buf[5 : 5+aclLen],
	}, nil
}

// Reassembler rebuilds L2CAP frames from a connection's ACL fragments.
type Reassembler struct {
	cid  uint16
	need int
	buf  []byte
}

// Push consumes one ACL fragment. When the fragment completes an L2CAP frame it
// returns the channel ID, the frame payload, and true.
func (r *Reassembler) Push(pb uint8, data []byte) (uint16, []byte, bool) {
	if pb == pbContinuing {
		if r.buf == nil {
			return 0, nil, false // continuation without a start; drop
		}
		r.buf = append(r.buf, data...)
	} else {
		if len(data) < 4 {
			r.reset()
			return 0, nil, false
		}
		r.need = int(binary.LittleEndian.Uint16(data[0:2]))
		r.cid = binary.LittleEndian.Uint16(data[2:4])
		r.buf = append([]byte{}, data[4:]...)
	}
	if len(r.buf) < r.need {
		return 0, nil, false
	}
	cid, payload := r.cid, r.buf[:r.need]
	r.reset()
	return cid, payload, true
}

func (r *Reassembler) reset() {
	r.cid, r.need, r.buf = 0, 0, nil
}

// ACLPacket is a parsed HCI ACL data packet.
type ACLPacket struct {
	Handle  uint16
	PB      uint8
	CID     uint16
	Payload []byte // L2CAP payload (or the ATT PDU when CID == CIDATT)
}

// ParseACL parses an HCI ACL data packet without fragment reassembly
func ParseACL(buf []byte) (ACLPacket, error) {
	if len(buf) < 9 || buf[0] != PacketTypeACLData {
		return ACLPacket{}, ErrShortPacket
	}
	hf := binary.LittleEndian.Uint16(buf[1:3])
	aclLen := int(binary.LittleEndian.Uint16(buf[3:5]))
	if len(buf) < 5+aclLen || aclLen < 4 {
		return ACLPacket{}, ErrShortPacket
	}
	l2capLen := int(binary.LittleEndian.Uint16(buf[5:7]))
	cid := binary.LittleEndian.Uint16(buf[7:9])
	if len(buf) < 9+l2capLen {
		return ACLPacket{}, ErrShortPacket
	}
	return ACLPacket{
		Handle:  hf & 0x0FFF,
		PB:      uint8((hf >> 12) & 0x3),
		CID:     cid,
		Payload: buf[9 : 9+l2capLen],
	}, nil
}
