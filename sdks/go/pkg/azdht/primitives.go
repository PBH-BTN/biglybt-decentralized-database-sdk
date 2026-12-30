package azdht

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
)

// Address represents a serialized UDP address (IPv4 7B or IPv6 19B).
type Address struct {
	IP   net.IP
	Port uint16
}

// UDPAddr converts Address to *net.UDPAddr.
func (a Address) UDPAddr() *net.UDPAddr {
	return &net.UDPAddr{
		IP:   a.IP,
		Port: int(a.Port),
	}
}

// AddressFromUDP creates an Address from a *net.UDPAddr.
func AddressFromUDP(u *net.UDPAddr) Address {
	if u == nil {
		return Address{IP: net.IPv4zero, Port: 0}
	}
	ip := u.IP
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return Address{IP: ip, Port: uint16(u.Port)}
}

func (a Address) String() string {
	return fmt.Sprintf("%s:%d", a.IP.String(), a.Port)
}

func (a Address) IPBytes() []byte {
	if a.IP == nil {
		return []byte{0, 0, 0, 0}
	}
	if v4 := a.IP.To4(); v4 != nil {
		return []byte(v4)
	}
	return []byte(a.IP.To16())
}

// Contact represents a DHT contact (CT_UDP, protocol_version, external_address).
type Contact struct {
	Type            uint8
	ProtocolVersion uint8
	Address         Address
	NodeID          [20]byte
	HasNodeID       bool
}

// GetNodeID returns the contact's 20-byte Node ID (computed if not cached).
func (c *Contact) GetNodeID() [20]byte {
	if c.HasNodeID {
		return c.NodeID
	}
	c.NodeID = ComputeNodeID(c.Address.IP, int(c.Address.Port), c.ProtocolVersion)
	c.HasNodeID = true
	return c.NodeID
}

// AltContact represents an alternative network contact.
type AltContact struct {
	NetworkType uint8
	Version     uint8
	Age         int16
	Props       []byte
}

// AltContactRequest is used in PING requests (proto >= 52).
type AltContactRequest struct {
	Network uint8
	Count   uint8
}

// TransportValue represents a stored DHT value on the wire.
type TransportValue struct {
	Version            int32
	CreationTime       int64 // Unix epoch ms
	Value              []byte
	Originator         Contact
	Flags              uint8
	LifeHours          uint8
	ReplicationControl uint8 // 0xFF = default
}

// VivaldiPosition represents a tagged network coordinate entry.
type VivaldiPosition struct {
	Type uint8
	Data []byte
}

// OriginalStats represents the stats structure in STATS_TYPE_ORIGINAL replies.
type OriginalStats struct {
	Counters      [17]int64
	VersionString []byte
	RouterUptime  int64
	RouterCount   int32
	KeysBlocked   int64
	KeyBlocksRecv int64
	KeyCount      int64
	ValueCount    int64
	StoreSize     int64
	KeyDivFreq    int64
	KeyDivSize    int64
}

// CountryStat represents a single 2-byte country code rate entry in v55 upload stats.
type CountryStat struct {
	Code [2]byte
	Avg  float32
}

// UploadStats represents the optional v55 trailer on NW_BIGLYBT_MAIN (4).
type UploadStats struct {
	Present   bool
	TotalRecv float32
	TotalSent float32
	RecvStats []CountryStat
	SentStats []CountryStat
}

// --- Low-level serialization primitives matching DHTUDPUtils ---

func writeLength(buf *bytes.Buffer, length int, maxLength int) error {
	if length < 0 || length > maxLength {
		return fmt.Errorf("azdht: length %d out of range [0, %d]", length, maxLength)
	}
	if maxLength < 256 {
		buf.WriteByte(byte(length))
	} else if maxLength < 65536 {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(length))
		buf.Write(b[:])
	} else {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(length))
		buf.Write(b[:])
	}
	return nil
}

func readLength(r *bytes.Reader, maxLength int) (int, error) {
	if maxLength < 256 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		return int(b), nil
	} else if maxLength < 65536 {
		var b [2]byte
		if _, err := r.Read(b[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(b[:]))
		if n > maxLength {
			return 0, fmt.Errorf("azdht: decoded length %d > max %d", n, maxLength)
		}
		return n, nil
	}
	var b [4]byte
	if _, err := r.Read(b[:]); err != nil {
		return 0, err
	}
	n := int(int32(binary.BigEndian.Uint32(b[:])))
	if n < 0 || n > maxLength {
		return 0, fmt.Errorf("azdht: decoded length %d out of range [0, %d]", n, maxLength)
	}
	return n, nil
}

func readExact(r *bytes.Reader, n int) ([]byte, error) {
	if n < 0 || n > r.Len() {
		return nil, fmt.Errorf("azdht: need %d bytes, have %d", n, r.Len())
	}
	out := make([]byte, n)
	if n > 0 {
		if _, err := r.Read(out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func writeByteArray(buf *bytes.Buffer, data []byte, maxLength int) error {
	if err := writeLength(buf, len(data), maxLength); err != nil {
		return err
	}
	buf.Write(data)
	return nil
}

func readByteArray(r *bytes.Reader, maxLength int) ([]byte, error) {
	n, err := readLength(r, maxLength)
	if err != nil {
		return nil, err
	}
	return readExact(r, n)
}

func writeByteArrayArray(buf *bytes.Buffer, items [][]byte, maxLength int) error {
	if err := writeLength(buf, len(items), maxLength); err != nil {
		return err
	}
	for _, it := range items {
		if err := writeByteArray(buf, it, maxLength); err != nil {
			return err
		}
	}
	return nil
}

func readByteArrayArray(r *bytes.Reader, maxLength int) ([][]byte, error) {
	n, err := readLength(r, maxLength)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		b, err := readByteArray(r, maxLength)
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

func writeAddress(buf *bytes.Buffer, addr Address) error {
	ipb := addr.IPBytes()
	if len(ipb) != 4 && len(ipb) != 16 {
		ipb = []byte{0, 0, 0, 0}
	}
	if err := writeByteArray(buf, ipb, 16); err != nil {
		return err
	}
	return binary.Write(buf, binary.BigEndian, addr.Port)
}

func readAddress(r *bytes.Reader) (Address, error) {
	ipb, err := readByteArray(r, 16)
	if err != nil {
		return Address{}, err
	}
	if len(ipb) != 4 && len(ipb) != 16 {
		return Address{}, fmt.Errorf("azdht: invalid IP byte length %d", len(ipb))
	}
	var port uint16
	if err := binary.Read(r, binary.BigEndian, &port); err != nil {
		return Address{}, err
	}
	return Address{IP: net.IP(ipb), Port: port}, nil
}

func writeContact(buf *bytes.Buffer, c Contact) error {
	ct := c.Type
	if ct == 0 {
		ct = CTUDP
	}
	buf.WriteByte(ct)
	buf.WriteByte(c.ProtocolVersion)
	return writeAddress(buf, c.Address)
}

func readContact(r *bytes.Reader) (Contact, error) {
	ct, err := r.ReadByte()
	if err != nil {
		return Contact{}, err
	}
	pv, err := r.ReadByte()
	if err != nil {
		return Contact{}, err
	}
	addr, err := readAddress(r)
	if err != nil {
		return Contact{}, err
	}
	c := Contact{
		Type:            ct,
		ProtocolVersion: pv,
		Address:         addr,
	}
	return c, nil
}

func writeContacts(buf *bytes.Buffer, contacts []Contact) error {
	if err := writeLength(buf, len(contacts), 65535); err != nil {
		return err
	}
	for _, c := range contacts {
		if err := writeContact(buf, c); err != nil {
			return err
		}
	}
	return nil
}

func readContacts(r *bytes.Reader) ([]Contact, error) {
	n, err := readLength(r, 65535)
	if err != nil {
		return nil, err
	}
	out := make([]Contact, n)
	for i := 0; i < n; i++ {
		c, err := readContact(r)
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

func writeAltContact(buf *bytes.Buffer, c AltContact) error {
	buf.WriteByte(c.NetworkType)
	buf.WriteByte(c.Version)
	if err := binary.Write(buf, binary.BigEndian, c.Age); err != nil {
		return err
	}
	return writeByteArray(buf, c.Props, 65535)
}

func readAltContact(r *bytes.Reader) (AltContact, error) {
	nt, err := r.ReadByte()
	if err != nil {
		return AltContact{}, err
	}
	ver, err := r.ReadByte()
	if err != nil {
		return AltContact{}, err
	}
	var age int16
	if err := binary.Read(r, binary.BigEndian, &age); err != nil {
		return AltContact{}, err
	}
	props, err := readByteArray(r, 65535)
	if err != nil {
		return AltContact{}, err
	}
	return AltContact{NetworkType: nt, Version: ver, Age: age, Props: props}, nil
}

func writeAltContacts(buf *bytes.Buffer, contacts []AltContact) error {
	if len(contacts) > 64 {
		contacts = contacts[:64]
	}
	if err := writeLength(buf, len(contacts), 64); err != nil {
		return err
	}
	for _, c := range contacts {
		if err := writeAltContact(buf, c); err != nil {
			return err
		}
	}
	return nil
}

func readAltContacts(r *bytes.Reader) ([]AltContact, error) {
	n, err := readLength(r, 64)
	if err != nil {
		return nil, err
	}
	out := make([]AltContact, n)
	for i := 0; i < n; i++ {
		c, err := readAltContact(r)
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

func writeTransportValue(buf *bytes.Buffer, v TransportValue, proto uint8, skew int64) error {
	ver := v.Version
	if proto < ProtocolVersionRemoveDistVer {
		ver = 0
	}
	if err := binary.Write(buf, binary.BigEndian, ver); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, v.CreationTime+skew); err != nil {
		return err
	}
	if err := writeByteArray(buf, v.Value, MaxValueSize); err != nil {
		return err
	}
	if err := writeContact(buf, v.Originator); err != nil {
		return err
	}
	buf.WriteByte(v.Flags)
	if proto >= ProtocolVersionLongerLife {
		buf.WriteByte(v.LifeHours)
	}
	if proto >= ProtocolVersionReplControl {
		rc := v.ReplicationControl
		if rc == 0 {
			rc = 0xFF
		}
		buf.WriteByte(rc)
	}
	return nil
}

func readTransportValue(r *bytes.Reader, proto uint8, skew int64) (TransportValue, error) {
	var v TransportValue
	if err := binary.Read(r, binary.BigEndian, &v.Version); err != nil {
		return v, err
	}
	if err := binary.Read(r, binary.BigEndian, &v.CreationTime); err != nil {
		return v, err
	}
	v.CreationTime += skew
	val, err := readByteArray(r, MaxValueSize)
	if err != nil {
		return v, err
	}
	v.Value = val
	orig, err := readContact(r)
	if err != nil {
		return v, err
	}
	v.Originator = orig
	flags, err := r.ReadByte()
	if err != nil {
		return v, err
	}
	v.Flags = flags
	if proto >= ProtocolVersionLongerLife {
		lh, err := r.ReadByte()
		if err != nil {
			return v, err
		}
		v.LifeHours = lh
	}
	if proto >= ProtocolVersionReplControl {
		rc, err := r.ReadByte()
		if err != nil {
			return v, err
		}
		v.ReplicationControl = rc
	}
	return v, nil
}

func writeTransportValues(buf *bytes.Buffer, values []TransportValue, proto uint8, skew int64) error {
	if err := writeLength(buf, len(values), 65535); err != nil {
		return err
	}
	for _, v := range values {
		if err := writeTransportValue(buf, v, proto, skew); err != nil {
			return err
		}
	}
	return nil
}

func readTransportValues(r *bytes.Reader, proto uint8, skew int64) ([]TransportValue, error) {
	n, err := readLength(r, 65535)
	if err != nil {
		return nil, err
	}
	out := make([]TransportValue, n)
	for i := 0; i < n; i++ {
		v, err := readTransportValue(r, proto, skew)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func writeTransportValuesArray(buf *bytes.Buffer, valueSets [][]TransportValue, proto uint8, skew int64, maxLen int) error {
	if err := writeLength(buf, len(valueSets), maxLen); err != nil {
		return err
	}
	for _, vs := range valueSets {
		if err := writeTransportValues(buf, vs, proto, skew); err != nil {
			return err
		}
	}
	return nil
}

func readTransportValuesArray(r *bytes.Reader, proto uint8, skew int64, maxLen int) ([][]TransportValue, error) {
	n, err := readLength(r, maxLen)
	if err != nil {
		return nil, err
	}
	out := make([][]TransportValue, n)
	for i := 0; i < n; i++ {
		vs, err := readTransportValues(r, proto, skew)
		if err != nil {
			return nil, err
		}
		out[i] = vs
	}
	return out, nil
}

func writeVivaldi(buf *bytes.Buffer, proto uint8, positions []VivaldiPosition) error {
	if proto >= ProtocolVersionGenericNetPos {
		if proto < ProtocolVersionPacketFlags && len(positions) == 0 {
			var nanData [16]byte
			nanBits := math.Float32bits(float32(math.NaN()))
			for i := 0; i < 4; i++ {
				binary.BigEndian.PutUint32(nanData[i*4:], nanBits)
			}
			positions = []VivaldiPosition{{Type: PosTypeVivaldiV1, Data: nanData[:]}}
		}
		if len(positions) > 255 {
			return errors.New("azdht: too many vivaldi positions")
		}
		buf.WriteByte(byte(len(positions)))
		for _, p := range positions {
			buf.WriteByte(p.Type)
			buf.WriteByte(byte(len(p.Data)))
			buf.Write(p.Data)
		}
		return nil
	}
	// Legacy V1 (<15): 4 float32s (NaN if absent)
	if len(positions) > 0 && len(positions[0].Data) == 16 {
		buf.Write(positions[0].Data)
		return nil
	}
	nanBits := math.Float32bits(float32(math.NaN()))
	for i := 0; i < 4; i++ {
		if err := binary.Write(buf, binary.BigEndian, nanBits); err != nil {
			return err
		}
	}
	return nil
}

func readVivaldi(r *bytes.Reader, proto uint8) ([]VivaldiPosition, error) {
	if proto >= ProtocolVersionGenericNetPos {
		count, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		out := make([]VivaldiPosition, count)
		for i := 0; i < int(count); i++ {
			pt, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			sz, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			d, err := readExact(r, int(sz))
			if err != nil {
				return nil, err
			}
			out[i] = VivaldiPosition{Type: pt, Data: d}
		}
		return out, nil
	}
	d, err := readExact(r, 16)
	if err != nil {
		return nil, err
	}
	return []VivaldiPosition{{Type: PosTypeVivaldiV1, Data: d}}, nil
}

func writeUploadStats(buf *bytes.Buffer, stats *UploadStats) error {
	if stats == nil || !stats.Present {
		buf.WriteByte(0xFF)
		return nil
	}
	buf.WriteByte(0x02)
	if err := binary.Write(buf, binary.BigEndian, stats.TotalRecv); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, stats.TotalSent); err != nil {
		return err
	}
	if err := writeCountryStats(buf, stats.RecvStats); err != nil {
		return err
	}
	return writeCountryStats(buf, stats.SentStats)
}

func writeCountryStats(buf *bytes.Buffer, items []CountryStat) error {
	if len(items) > 24 {
		items = items[:24]
	}
	buf.WriteByte(byte(len(items)))
	for _, it := range items {
		buf.Write(it.Code[:])
		if err := binary.Write(buf, binary.BigEndian, it.Avg); err != nil {
			return err
		}
	}
	return nil
}

func readUploadStats(r *bytes.Reader) (*UploadStats, error) {
	b, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if b == 0xFF {
		return &UploadStats{Present: false}, nil
	}
	if b != 0x02 {
		return nil, fmt.Errorf("azdht: unexpected upload stats version 0x%02x", b)
	}
	st := &UploadStats{Present: true}
	if err := binary.Read(r, binary.BigEndian, &st.TotalRecv); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.BigEndian, &st.TotalSent); err != nil {
		return nil, err
	}
	recv, err := readCountryStats(r)
	if err != nil {
		return nil, err
	}
	sent, err := readCountryStats(r)
	if err != nil {
		return nil, err
	}
	st.RecvStats = recv
	st.SentStats = sent
	return st, nil
}

func readCountryStats(r *bytes.Reader) ([]CountryStat, error) {
	n, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	out := make([]CountryStat, n)
	for i := 0; i < int(n); i++ {
		if _, err := r.Read(out[i].Code[:]); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.BigEndian, &out[i].Avg); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func writeOriginalStats(buf *bytes.Buffer, proto uint8, st OriginalStats) error {
	for i := 0; i < 17; i++ {
		if err := binary.Write(buf, binary.BigEndian, st.Counters[i]); err != nil {
			return err
		}
	}
	if err := writeByteArray(buf, st.VersionString, 64); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, st.RouterUptime); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.BigEndian, st.RouterCount); err != nil {
		return err
	}
	if proto >= ProtocolVersionVendorID {
		if err := binary.Write(buf, binary.BigEndian, st.KeysBlocked); err != nil {
			return err
		}
		if err := binary.Write(buf, binary.BigEndian, st.KeyBlocksRecv); err != nil {
			return err
		}
	}
	if proto >= ProtocolVersionMoreStats {
		if err := binary.Write(buf, binary.BigEndian, st.KeyCount); err != nil {
			return err
		}
		if err := binary.Write(buf, binary.BigEndian, st.ValueCount); err != nil {
			return err
		}
		if err := binary.Write(buf, binary.BigEndian, st.StoreSize); err != nil {
			return err
		}
		if err := binary.Write(buf, binary.BigEndian, st.KeyDivFreq); err != nil {
			return err
		}
		if err := binary.Write(buf, binary.BigEndian, st.KeyDivSize); err != nil {
			return err
		}
	}
	return nil
}

func readOriginalStats(r *bytes.Reader, proto uint8) (OriginalStats, error) {
	var st OriginalStats
	for i := 0; i < 17; i++ {
		if err := binary.Read(r, binary.BigEndian, &st.Counters[i]); err != nil {
			return st, err
		}
	}
	vs, err := readByteArray(r, 64)
	if err != nil {
		return st, err
	}
	st.VersionString = vs
	if err := binary.Read(r, binary.BigEndian, &st.RouterUptime); err != nil {
		return st, err
	}
	if err := binary.Read(r, binary.BigEndian, &st.RouterCount); err != nil {
		return st, err
	}
	if proto >= ProtocolVersionVendorID {
		if err := binary.Read(r, binary.BigEndian, &st.KeysBlocked); err != nil {
			return st, err
		}
		if err := binary.Read(r, binary.BigEndian, &st.KeyBlocksRecv); err != nil {
			return st, err
		}
	}
	if proto >= ProtocolVersionMoreStats {
		if err := binary.Read(r, binary.BigEndian, &st.KeyCount); err != nil {
			return st, err
		}
		if err := binary.Read(r, binary.BigEndian, &st.ValueCount); err != nil {
			return st, err
		}
		if err := binary.Read(r, binary.BigEndian, &st.StoreSize); err != nil {
			return st, err
		}
		if err := binary.Read(r, binary.BigEndian, &st.KeyDivFreq); err != nil {
			return st, err
		}
		if err := binary.Read(r, binary.BigEndian, &st.KeyDivSize); err != nil {
			return st, err
		}
	}
	return st, nil
}
