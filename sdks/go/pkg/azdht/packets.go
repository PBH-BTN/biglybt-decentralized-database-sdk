package azdht

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// RequestHeader is the 44-byte (IPv4) / 56-byte (IPv6) PRUDP AzDHT request header
// (for protocol_version >= 53). Also used bidirectionally by ACT_DATA (1035).
type RequestHeader struct {
	ConnectionID         int64
	Action               int32
	TransactionID        int32
	ProtocolVersion      uint8
	VendorID             uint8
	Network              int32
	OriginatorVersion    uint8
	OriginatorAddress    Address
	OriginatorInstanceID int32
	OriginatorTime       int64
	Flags                uint8
	Flags2               uint8
}

// Encode writes the RequestHeader to buf.
func (h RequestHeader) Encode(buf *bytes.Buffer) error {
	if err := binary.Write(buf, binary.BigEndian, h.ConnectionID); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, h.Action); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, h.TransactionID); err != nil {
		return err
	}
	buf.WriteByte(h.ProtocolVersion)
	if h.ProtocolVersion >= ProtocolVersionVendorID {
		buf.WriteByte(h.VendorID)
	}
	if h.ProtocolVersion >= ProtocolVersionNetworks {
		if err := binary.Write(buf, binary.BigEndian, h.Network); err != nil {
			return err
		}
		buf.WriteByte(h.OriginatorVersion)
	}
	if err := writeAddress(buf, h.OriginatorAddress); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, h.OriginatorInstanceID); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, h.OriginatorTime); err != nil {
		return err
	}
	if h.ProtocolVersion >= ProtocolVersionPacketFlags {
		buf.WriteByte(h.Flags)
	}
	if h.ProtocolVersion >= ProtocolVersionPacketFlags2 {
		buf.WriteByte(h.Flags2)
	}
	return nil
}

// DecodeRequestHeader reads a RequestHeader from r.
func DecodeRequestHeader(r *bytes.Reader) (RequestHeader, error) {
	var h RequestHeader
	if r.Len() < 17 {
		return h, errors.New("azdht: request header too short")
	}
	if err := binary.Read(r, binary.BigEndian, &h.ConnectionID); err != nil {
		return h, err
	}
	if err := binary.Read(r, binary.BigEndian, &h.Action); err != nil {
		return h, err
	}
	if err := binary.Read(r, binary.BigEndian, &h.TransactionID); err != nil {
		return h, err
	}
	pv, err := r.ReadByte()
	if err != nil {
		return h, err
	}
	h.ProtocolVersion = pv
	if h.ProtocolVersion >= ProtocolVersionVendorID {
		vid, err := r.ReadByte()
		if err != nil {
			return h, err
		}
		h.VendorID = vid
	}
	if h.ProtocolVersion >= ProtocolVersionNetworks {
		if err := binary.Read(r, binary.BigEndian, &h.Network); err != nil {
			return h, err
		}
		ov, err := r.ReadByte()
		if err != nil {
			return h, err
		}
		h.OriginatorVersion = ov
	}
	addr, err := readAddress(r)
	if err != nil {
		return h, err
	}
	h.OriginatorAddress = addr
	if err := binary.Read(r, binary.BigEndian, &h.OriginatorInstanceID); err != nil {
		return h, err
	}
	if err := binary.Read(r, binary.BigEndian, &h.OriginatorTime); err != nil {
		return h, err
	}
	if h.ProtocolVersion >= ProtocolVersionPacketFlags {
		f, err := r.ReadByte()
		if err != nil {
			return h, err
		}
		h.Flags = f
	}
	if h.ProtocolVersion >= ProtocolVersionPacketFlags2 {
		f2, err := r.ReadByte()
		if err != nil {
			return h, err
		}
		h.Flags2 = f2
	}
	return h, nil
}

// ReplyHeader is the 30-byte PRUDP AzDHT reply header (for protocol_version >= 54).
// Note: Action and TransactionID precede ConnectionID.
type ReplyHeader struct {
	Action           int32
	TransactionID    int32
	ConnectionID     int64
	ProtocolVersion  uint8
	VendorID         uint8
	Network          int32
	TargetInstanceID int32
	Flags            uint8
	Flags2           uint8
	ProcessingTime   uint16
}

// Encode writes the ReplyHeader to buf.
func (h ReplyHeader) Encode(buf *bytes.Buffer) error {
	if err := binary.Write(buf, binary.BigEndian, h.Action); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, h.TransactionID); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, h.ConnectionID); err != nil {
		return err
	}
	buf.WriteByte(h.ProtocolVersion)
	if h.ProtocolVersion >= ProtocolVersionVendorID {
		buf.WriteByte(h.VendorID)
	}
	if h.ProtocolVersion >= ProtocolVersionNetworks {
		if err := binary.Write(buf, binary.BigEndian, h.Network); err != nil {
			return err
		}
	}
	if err := binary.Write(buf, binary.BigEndian, h.TargetInstanceID); err != nil {
		return err
	}
	if h.ProtocolVersion >= ProtocolVersionPacketFlags {
		buf.WriteByte(h.Flags)
	}
	if h.ProtocolVersion >= ProtocolVersionPacketFlags2 {
		buf.WriteByte(h.Flags2)
	}
	if h.ProtocolVersion >= ProtocolVersionProcTime {
		if err := binary.Write(buf, binary.BigEndian, h.ProcessingTime); err != nil {
			return err
		}
	}
	return nil
}

// DecodeReplyHeader reads a ReplyHeader from r.
func DecodeReplyHeader(r *bytes.Reader) (ReplyHeader, error) {
	var h ReplyHeader
	if r.Len() < 17 {
		return h, errors.New("azdht: reply header too short")
	}
	if err := binary.Read(r, binary.BigEndian, &h.Action); err != nil {
		return h, err
	}
	if err := binary.Read(r, binary.BigEndian, &h.TransactionID); err != nil {
		return h, err
	}
	if err := binary.Read(r, binary.BigEndian, &h.ConnectionID); err != nil {
		return h, err
	}
	pv, err := r.ReadByte()
	if err != nil {
		return h, err
	}
	h.ProtocolVersion = pv
	if h.ProtocolVersion >= ProtocolVersionVendorID {
		vid, err := r.ReadByte()
		if err != nil {
			return h, err
		}
		h.VendorID = vid
	}
	if h.ProtocolVersion >= ProtocolVersionNetworks {
		if err := binary.Read(r, binary.BigEndian, &h.Network); err != nil {
			return h, err
		}
	}
	if err := binary.Read(r, binary.BigEndian, &h.TargetInstanceID); err != nil {
		return h, err
	}
	if h.ProtocolVersion >= ProtocolVersionPacketFlags {
		f, err := r.ReadByte()
		if err != nil {
			return h, err
		}
		h.Flags = f
	}
	if h.ProtocolVersion >= ProtocolVersionPacketFlags2 {
		f2, err := r.ReadByte()
		if err != nil {
			return h, err
		}
		h.Flags2 = f2
	}
	if h.ProtocolVersion >= ProtocolVersionProcTime {
		if err := binary.Read(r, binary.BigEndian, &h.ProcessingTime); err != nil {
			return h, err
		}
	}
	return h, nil
}

// IsRequestAction reports whether the given PRUDP action ID uses the RequestHeader.
// ACT_DATA (1035) ALWAYS uses RequestHeader in both directions.
func IsRequestAction(action int32) bool {
	switch action {
	case ActRequestPing, ActRequestStore, ActRequestFindNode, ActRequestFindValue,
		ActRequestStats, ActData, ActRequestKeyBlock, ActRequestQueryStore:
		return true
	default:
		return false
	}
}

// --- RPC Payloads ---

type PingRequest struct {
	AltRequests []AltContactRequest
	UploadStats *UploadStats
}

func (p PingRequest) Encode(buf *bytes.Buffer, proto uint8, network int32) error {
	if proto >= ProtocolVersionAltContacts {
		n := len(p.AltRequests)
		if n > MaxAltContactsReq {
			n = MaxAltContactsReq
		}
		buf.WriteByte(byte(n))
		for i := 0; i < n; i++ {
			buf.WriteByte(p.AltRequests[i].Network)
			buf.WriteByte(p.AltRequests[i].Count)
		}
	}
	if network == NWBiglyBT && proto >= ProtocolVersionUploadStats {
		return writeUploadStats(buf, p.UploadStats)
	}
	return nil
}

func DecodePingRequest(r *bytes.Reader, proto uint8, network int32) (PingRequest, error) {
	var p PingRequest
	if proto >= ProtocolVersionAltContacts && r.Len() > 0 {
		n, err := r.ReadByte()
		if err != nil {
			return p, err
		}
		p.AltRequests = make([]AltContactRequest, n)
		for i := 0; i < int(n); i++ {
			netw, err := r.ReadByte()
			if err != nil {
				return p, err
			}
			cnt, err := r.ReadByte()
			if err != nil {
				return p, err
			}
			p.AltRequests[i] = AltContactRequest{Network: netw, Count: cnt}
		}
	}
	if network == NWBiglyBT && proto >= ProtocolVersionUploadStats && r.Len() > 0 {
		us, err := readUploadStats(r)
		if err != nil {
			return p, err
		}
		p.UploadStats = us
	}
	return p, nil
}

type PingReply struct {
	Vivaldi     []VivaldiPosition
	AltContacts []AltContact
	UploadStats *UploadStats
}

func (p PingReply) Encode(buf *bytes.Buffer, proto uint8, network int32) error {
	if proto >= ProtocolVersionVivaldi {
		if err := writeVivaldi(buf, proto, p.Vivaldi); err != nil {
			return err
		}
	}
	if proto >= ProtocolVersionAltContacts {
		ac := p.AltContacts
		if len(ac) > MaxAltContactsReq {
			ac = ac[:MaxAltContactsReq]
		}
		if err := writeAltContacts(buf, ac); err != nil {
			return err
		}
	}
	if network == NWBiglyBT && proto >= ProtocolVersionUploadStats {
		return writeUploadStats(buf, p.UploadStats)
	}
	return nil
}

func DecodePingReply(r *bytes.Reader, proto uint8, network int32) (PingReply, error) {
	var p PingReply
	if proto >= ProtocolVersionVivaldi && r.Len() > 0 {
		viv, err := readVivaldi(r, proto)
		if err != nil {
			return p, err
		}
		p.Vivaldi = viv
	}
	if proto >= ProtocolVersionAltContacts && r.Len() > 0 {
		ac, err := readAltContacts(r)
		if err != nil {
			return p, err
		}
		p.AltContacts = ac
	}
	if network == NWBiglyBT && proto >= ProtocolVersionUploadStats && r.Len() > 0 {
		us, err := readUploadStats(r)
		if err != nil {
			return p, err
		}
		p.UploadStats = us
	}
	return p, nil
}

type FindNodeRequest struct {
	TargetID         []byte
	NodeStatus       int32
	EstimatedDHTSize int32
	UploadStats      *UploadStats
}

func (p FindNodeRequest) Encode(buf *bytes.Buffer, proto uint8, network int32) error {
	if err := writeByteArray(buf, p.TargetID, 64); err != nil {
		return err
	}
	if proto >= ProtocolVersionMoreNodeStatus {
		if err := binary.Write(buf, binary.BigEndian, p.NodeStatus); err != nil {
			return err
		}
		if err := binary.Write(buf, binary.BigEndian, p.EstimatedDHTSize); err != nil {
			return err
		}
	}
	if network == NWBiglyBT && proto >= ProtocolVersionUploadStats && p.UploadStats != nil {
		return writeUploadStats(buf, p.UploadStats)
	}
	return nil
}

func DecodeFindNodeRequest(r *bytes.Reader, proto uint8, network int32) (FindNodeRequest, error) {
	var p FindNodeRequest
	id, err := readByteArray(r, 64)
	if err != nil {
		return p, err
	}
	p.TargetID = id
	if proto >= ProtocolVersionMoreNodeStatus {
		if err := binary.Read(r, binary.BigEndian, &p.NodeStatus); err != nil {
			return p, err
		}
		if err := binary.Read(r, binary.BigEndian, &p.EstimatedDHTSize); err != nil {
			return p, err
		}
	}
	if network == NWBiglyBT && proto >= ProtocolVersionUploadStats && r.Len() > 0 {
		us, err := readUploadStats(r)
		if err != nil {
			return p, err
		}
		p.UploadStats = us
	}
	return p, nil
}

type FindNodeReply struct {
	RandomID         int32
	NodeStatus       int32
	EstimatedDHTSize int32
	Vivaldi          []VivaldiPosition
	Contacts         []Contact
}

func (p FindNodeReply) Encode(buf *bytes.Buffer, proto uint8) error {
	if proto >= ProtocolVersionAntiSpoof {
		if err := binary.Write(buf, binary.BigEndian, p.RandomID); err != nil {
			return err
		}
	}
	if proto >= ProtocolVersionXferStatus {
		if err := binary.Write(buf, binary.BigEndian, p.NodeStatus); err != nil {
			return err
		}
	}
	if proto >= ProtocolVersionSizeEstimate {
		if err := binary.Write(buf, binary.BigEndian, p.EstimatedDHTSize); err != nil {
			return err
		}
	}
	if proto >= ProtocolVersionVivaldi {
		if err := writeVivaldi(buf, proto, p.Vivaldi); err != nil {
			return err
		}
	}
	return writeContacts(buf, p.Contacts)
}

func DecodeFindNodeReply(r *bytes.Reader, proto uint8) (FindNodeReply, error) {
	var p FindNodeReply
	if proto >= ProtocolVersionAntiSpoof {
		if err := binary.Read(r, binary.BigEndian, &p.RandomID); err != nil {
			return p, err
		}
	}
	if proto >= ProtocolVersionXferStatus {
		if err := binary.Read(r, binary.BigEndian, &p.NodeStatus); err != nil {
			return p, err
		}
	}
	if proto >= ProtocolVersionSizeEstimate {
		if err := binary.Read(r, binary.BigEndian, &p.EstimatedDHTSize); err != nil {
			return p, err
		}
	}
	if proto >= ProtocolVersionVivaldi {
		viv, err := readVivaldi(r, proto)
		if err != nil {
			return p, err
		}
		p.Vivaldi = viv
	}
	contacts, err := readContacts(r)
	if err != nil {
		return p, err
	}
	p.Contacts = contacts
	return p, nil
}

type StoreRequest struct {
	RandomID  int32
	Keys      [][]byte
	ValueSets [][]TransportValue
}

func (p StoreRequest) Encode(buf *bytes.Buffer, proto uint8) error {
	if proto >= ProtocolVersionAntiSpoof {
		if err := binary.Write(buf, binary.BigEndian, p.RandomID); err != nil {
			return err
		}
	}
	if err := writeByteArrayArray(buf, p.Keys, MaxKeysPerPacket); err != nil {
		return err
	}
	return writeTransportValuesArray(buf, p.ValueSets, proto, 0, MaxKeysPerPacket)
}

func DecodeStoreRequest(r *bytes.Reader, proto uint8, clockSkew int64) (StoreRequest, error) {
	var p StoreRequest
	if proto >= ProtocolVersionAntiSpoof {
		if err := binary.Read(r, binary.BigEndian, &p.RandomID); err != nil {
			return p, err
		}
	}
	keys, err := readByteArrayArray(r, MaxKeysPerPacket)
	if err != nil {
		return p, err
	}
	p.Keys = keys
	vsets, err := readTransportValuesArray(r, proto, clockSkew, MaxKeysPerPacket)
	if err != nil {
		return p, err
	}
	p.ValueSets = vsets
	return p, nil
}

type StoreReply struct {
	Diversify   []byte
	UploadStats *UploadStats
}

func (p StoreReply) Encode(buf *bytes.Buffer, proto uint8, network int32) error {
	if proto >= ProtocolVersionDivAndCont {
		if err := writeByteArray(buf, p.Diversify, MaxKeysPerPacket); err != nil {
			return err
		}
	}
	if network == NWBiglyBT && proto >= ProtocolVersionUploadStats && p.UploadStats != nil {
		return writeUploadStats(buf, p.UploadStats)
	}
	return nil
}

func DecodeStoreReply(r *bytes.Reader, proto uint8, network int32) (StoreReply, error) {
	var p StoreReply
	if proto >= ProtocolVersionDivAndCont {
		div, err := readByteArray(r, MaxKeysPerPacket)
		if err != nil {
			return p, err
		}
		p.Diversify = div
	}
	if network == NWBiglyBT && proto >= ProtocolVersionUploadStats && r.Len() > 0 {
		us, err := readUploadStats(r)
		if err != nil {
			return p, err
		}
		p.UploadStats = us
	}
	return p, nil
}

type FindValueRequest struct {
	KeyID         []byte
	Flags         uint8
	MaximumValues uint8
}

func (p FindValueRequest) Encode(buf *bytes.Buffer) error {
	if err := writeByteArray(buf, p.KeyID, 64); err != nil {
		return err
	}
	buf.WriteByte(p.Flags)
	buf.WriteByte(p.MaximumValues)
	return nil
}

func DecodeFindValueRequest(r *bytes.Reader) (FindValueRequest, error) {
	var p FindValueRequest
	k, err := readByteArray(r, 64)
	if err != nil {
		return p, err
	}
	p.KeyID = k
	f, err := r.ReadByte()
	if err != nil {
		return p, err
	}
	p.Flags = f
	mv, err := r.ReadByte()
	if err != nil {
		return p, err
	}
	p.MaximumValues = mv
	return p, nil
}

type FindValueReply struct {
	HasContinuation     bool
	IsValue             bool
	DiversificationType uint8
	Values              []TransportValue
	Contacts            []Contact
	Vivaldi             []VivaldiPosition
}

func (p FindValueReply) Encode(buf *bytes.Buffer, proto uint8, clockSkew int64) error {
	if proto >= ProtocolVersionDivAndCont {
		if p.HasContinuation {
			buf.WriteByte(1)
		} else {
			buf.WriteByte(0)
		}
	}
	if p.IsValue {
		buf.WriteByte(1)
		if proto >= ProtocolVersionDivAndCont {
			dt := p.DiversificationType
			if dt == 0 {
				dt = DTNone
			}
			buf.WriteByte(dt)
		}
		return writeTransportValues(buf, p.Values, proto, -clockSkew)
	}
	buf.WriteByte(0)
	if err := writeContacts(buf, p.Contacts); err != nil {
		return err
	}
	if proto >= ProtocolVersionVivaldiFV {
		return writeVivaldi(buf, proto, p.Vivaldi)
	}
	return nil
}

func DecodeFindValueReply(r *bytes.Reader, proto uint8) (FindValueReply, error) {
	var p FindValueReply
	if proto >= ProtocolVersionDivAndCont {
		b, err := r.ReadByte()
		if err != nil {
			return p, err
		}
		p.HasContinuation = b != 0
	}
	iv, err := r.ReadByte()
	if err != nil {
		return p, err
	}
	p.IsValue = iv != 0
	if p.IsValue {
		if proto >= ProtocolVersionDivAndCont {
			dt, err := r.ReadByte()
			if err != nil {
				return p, err
			}
			p.DiversificationType = dt
		}
		vals, err := readTransportValues(r, proto, 0)
		if err != nil {
			return p, err
		}
		p.Values = vals
		return p, nil
	}
	contacts, err := readContacts(r)
	if err != nil {
		return p, err
	}
	p.Contacts = contacts
	if proto >= ProtocolVersionVivaldiFV && r.Len() > 0 {
		viv, err := readVivaldi(r, proto)
		if err != nil {
			return p, err
		}
		p.Vivaldi = viv
	}
	return p, nil
}

type ErrorReply struct {
	ErrorType         int32
	OriginatorAddress Address
	KeyBlockRequest   []byte
	KeyBlockSignature []byte
}

func (p ErrorReply) Encode(buf *bytes.Buffer) error {
	if err := binary.Write(buf, binary.BigEndian, p.ErrorType); err != nil {
		return err
	}
	switch p.ErrorType {
	case ETOriginatorAddressWrong:
		return writeAddress(buf, p.OriginatorAddress)
	case ETKeyBlocked:
		if err := writeByteArray(buf, p.KeyBlockRequest, 255); err != nil {
			return err
		}
		return writeByteArray(buf, p.KeyBlockSignature, 65535)
	}
	return nil
}

func DecodeErrorReply(r *bytes.Reader) (ErrorReply, error) {
	var p ErrorReply
	if err := binary.Read(r, binary.BigEndian, &p.ErrorType); err != nil {
		return p, err
	}
	switch p.ErrorType {
	case ETOriginatorAddressWrong:
		addr, err := readAddress(r)
		if err != nil {
			return p, err
		}
		p.OriginatorAddress = addr
	case ETKeyBlocked:
		kbr, err := readByteArray(r, 255)
		if err != nil {
			return p, err
		}
		kbs, err := readByteArray(r, 65535)
		if err != nil {
			return p, err
		}
		p.KeyBlockRequest = kbr
		p.KeyBlockSignature = kbs
	}
	return p, nil
}

type StatsRequest struct {
	StatsType int32
}

func (p StatsRequest) Encode(buf *bytes.Buffer, proto uint8) error {
	if proto >= ProtocolVersionGenericNetPos {
		return binary.Write(buf, binary.BigEndian, p.StatsType)
	}
	return nil
}

func DecodeStatsRequest(r *bytes.Reader, proto uint8) (StatsRequest, error) {
	var p StatsRequest
	if proto >= ProtocolVersionGenericNetPos && r.Len() >= 4 {
		if err := binary.Read(r, binary.BigEndian, &p.StatsType); err != nil {
			return p, err
		}
	} else {
		p.StatsType = StatsTypeOriginal
	}
	return p, nil
}

type StatsReply struct {
	StatsType     int32
	OriginalStats OriginalStats
	NewStats      []byte
}

func (p StatsReply) Encode(buf *bytes.Buffer, proto uint8) error {
	if proto >= ProtocolVersionGenericNetPos {
		if err := binary.Write(buf, binary.BigEndian, p.StatsType); err != nil {
			return err
		}
	}
	if proto < ProtocolVersionGenericNetPos || p.StatsType == StatsTypeOriginal {
		return writeOriginalStats(buf, proto, p.OriginalStats)
	}
	return writeByteArray(buf, p.NewStats, 65535)
}

func DecodeStatsReply(r *bytes.Reader, proto uint8) (StatsReply, error) {
	var p StatsReply
	if proto >= ProtocolVersionGenericNetPos {
		if err := binary.Read(r, binary.BigEndian, &p.StatsType); err != nil {
			return p, err
		}
	} else {
		p.StatsType = StatsTypeOriginal
	}
	if proto < ProtocolVersionGenericNetPos || p.StatsType == StatsTypeOriginal {
		st, err := readOriginalStats(r, proto)
		if err != nil {
			return p, err
		}
		p.OriginalStats = st
		return p, nil
	}
	ns, err := readByteArray(r, 65535)
	if err != nil {
		return p, err
	}
	p.NewStats = ns
	return p, nil
}

// DataPacket represents DHTUDPPacketData (ACT_DATA = 1035).
// Uses RequestHeader in both directions.
type DataPacket struct {
	PacketType    uint8
	TransferKey   []byte
	Key           []byte
	StartPosition int32
	Length        int32
	TotalLength   int32
	Data          []byte
}

func (p DataPacket) Encode(buf *bytes.Buffer, proto uint8) error {
	buf.WriteByte(p.PacketType)
	if err := writeByteArray(buf, p.TransferKey, 64); err != nil {
		return err
	}
	keyMax := 64
	if proto >= ProtocolVersionReplControl {
		keyMax = 255
	}
	if err := writeByteArray(buf, p.Key, keyMax); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, p.StartPosition); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, p.Length); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, p.TotalLength); err != nil {
		return err
	}
	return writeByteArray(buf, p.Data, 65535)
}

func DecodeDataPacket(r *bytes.Reader, proto uint8) (DataPacket, error) {
	var p DataPacket
	pt, err := r.ReadByte()
	if err != nil {
		return p, err
	}
	p.PacketType = pt
	tk, err := readByteArray(r, 64)
	if err != nil {
		return p, err
	}
	p.TransferKey = tk
	keyMax := 64
	if proto >= ProtocolVersionReplControl {
		keyMax = 255
	}
	k, err := readByteArray(r, keyMax)
	if err != nil {
		return p, err
	}
	p.Key = k
	if err := binary.Read(r, binary.BigEndian, &p.StartPosition); err != nil {
		return p, err
	}
	if err := binary.Read(r, binary.BigEndian, &p.Length); err != nil {
		return p, err
	}
	if err := binary.Read(r, binary.BigEndian, &p.TotalLength); err != nil {
		return p, err
	}
	d, err := readByteArray(r, 65535)
	if err != nil {
		return p, err
	}
	p.Data = d
	return p, nil
}

type KeyBlockRequest struct {
	RandomID          int32
	KeyBlockRequest   []byte
	KeyBlockSignature []byte
}

func (p KeyBlockRequest) Encode(buf *bytes.Buffer) error {
	if err := binary.Write(buf, binary.BigEndian, p.RandomID); err != nil {
		return err
	}
	if err := writeByteArray(buf, p.KeyBlockRequest, 255); err != nil {
		return err
	}
	return writeByteArray(buf, p.KeyBlockSignature, 65535)
}

func DecodeKeyBlockRequest(r *bytes.Reader) (KeyBlockRequest, error) {
	var p KeyBlockRequest
	if err := binary.Read(r, binary.BigEndian, &p.RandomID); err != nil {
		return p, err
	}
	kbr, err := readByteArray(r, 255)
	if err != nil {
		return p, err
	}
	kbs, err := readByteArray(r, 65535)
	if err != nil {
		return p, err
	}
	p.KeyBlockRequest = kbr
	p.KeyBlockSignature = kbs
	return p, nil
}

type QueryStoreGroup struct {
	Prefix   []byte
	Suffixes [][]byte
}

type QueryStoreRequest struct {
	HeaderLength uint8
	Groups       []QueryStoreGroup
}

func (p QueryStoreRequest) Encode(buf *bytes.Buffer) error {
	buf.WriteByte(p.HeaderLength)
	if err := binary.Write(buf, binary.BigEndian, int16(len(p.Groups))); err != nil {
		return err
	}
	for _, g := range p.Groups {
		buf.WriteByte(byte(len(g.Prefix)))
		buf.Write(g.Prefix)
		if err := binary.Write(buf, binary.BigEndian, int16(len(g.Suffixes))); err != nil {
			return err
		}
		for _, s := range g.Suffixes {
			buf.Write(s)
		}
	}
	return nil
}

func DecodeQueryStoreRequest(r *bytes.Reader) (QueryStoreRequest, error) {
	var p QueryStoreRequest
	hl, err := r.ReadByte()
	if err != nil {
		return p, err
	}
	p.HeaderLength = hl
	var numKeys int16
	if err := binary.Read(r, binary.BigEndian, &numKeys); err != nil {
		return p, err
	}
	p.Groups = make([]QueryStoreGroup, numKeys)
	for i := 0; i < int(numKeys); i++ {
		pl, err := r.ReadByte()
		if err != nil {
			return p, err
		}
		prefix, err := readExact(r, int(pl))
		if err != nil {
			return p, err
		}
		var ns int16
		if err := binary.Read(r, binary.BigEndian, &ns); err != nil {
			return p, err
		}
		sufLen := int(hl) - int(pl)
		if sufLen < 0 {
			return p, fmt.Errorf("azdht: invalid query store suffix len %d", sufLen)
		}
		suffixes := make([][]byte, ns)
		for j := 0; j < int(ns); j++ {
			suf, err := readExact(r, sufLen)
			if err != nil {
				return p, err
			}
			suffixes[j] = suf
		}
		p.Groups[i] = QueryStoreGroup{Prefix: prefix, Suffixes: suffixes}
	}
	return p, nil
}

// QueryStoreReply implements the BiglyBT bitmap precedence quirk:
// the wire bitmap is `size` bytes long (NOT ceil(size/8)), with only the
// first ceil(size/8) bytes holding MSB-first presence bits.
type QueryStoreReply struct {
	Size         int16
	HeaderLength uint8
	Bitmap       []byte
	Entries      [][]byte
}

func (p QueryStoreReply) Encode(buf *bytes.Buffer) error {
	if err := binary.Write(buf, binary.BigEndian, p.Size); err != nil {
		return err
	}
	if p.Size > 0 {
		buf.WriteByte(p.HeaderLength)
		bm := make([]byte, int(p.Size))
		copy(bm, p.Bitmap)
		buf.Write(bm)
		for i := 0; i < int(p.Size); i++ {
			if (bm[i>>3] & (0x80 >> uint(i&7))) != 0 {
				if i < len(p.Entries) {
					buf.Write(p.Entries[i])
				} else {
					buf.Write(make([]byte, int(p.HeaderLength)))
				}
			}
		}
	}
	return nil
}

func DecodeQueryStoreReply(r *bytes.Reader) (QueryStoreReply, error) {
	var p QueryStoreReply
	if err := binary.Read(r, binary.BigEndian, &p.Size); err != nil {
		return p, err
	}
	if p.Size > 0 {
		hl, err := r.ReadByte()
		if err != nil {
			return p, err
		}
		p.HeaderLength = hl
		// Quirk #1: bitmap is exactly `size` bytes long.
		bm, err := readExact(r, int(p.Size))
		if err != nil {
			return p, err
		}
		p.Bitmap = bm
		p.Entries = make([][]byte, int(p.Size))
		for i := 0; i < int(p.Size); i++ {
			if (bm[i>>3] & (0x80 >> uint(i&7))) != 0 {
				entry, err := readExact(r, int(hl))
				if err != nil {
					return p, err
				}
				p.Entries[i] = entry
			}
		}
	}
	return p, nil
}
