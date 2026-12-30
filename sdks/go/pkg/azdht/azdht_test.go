package azdht

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestHeaderSizes(t *testing.T) {
	// IPv4 request header must be exactly 44 bytes for proto >= 53.
	req4 := RequestHeader{
		ConnectionID:         NewConnectionID(),
		Action:               ActRequestPing,
		TransactionID:        42,
		ProtocolVersion:      ProtocolVersionBiglyBT,
		VendorID:             VendorIDAelitis,
		Network:              NWBiglyBT,
		OriginatorVersion:    ProtocolVersionBiglyBT,
		OriginatorAddress:    Address{IP: net.IPv4(127, 0, 0, 1), Port: 6881},
		OriginatorInstanceID: 12345,
		OriginatorTime:       time.Now().UnixMilli(),
		Flags:                GFNone,
		Flags2:               DefaultFlags2,
	}
	var buf4 bytes.Buffer
	if err := req4.Encode(&buf4); err != nil {
		t.Fatalf("Encode req4: %v", err)
	}
	if buf4.Len() != 44 {
		t.Fatalf("IPv4 request header size = %d, want 44", buf4.Len())
	}
	if _, err := DecodeRequestHeader(bytes.NewReader(buf4.Bytes())); err != nil {
		t.Fatalf("Decode req4: %v", err)
	}

	// IPv6 request header must be exactly 56 bytes for proto >= 53.
	req6 := req4
	req6.OriginatorAddress = Address{IP: net.ParseIP("2001:db8::1").To16(), Port: 6881}
	var buf6 bytes.Buffer
	if err := req6.Encode(&buf6); err != nil {
		t.Fatalf("Encode req6: %v", err)
	}
	if buf6.Len() != 56 {
		t.Fatalf("IPv6 request header size = %d, want 56", buf6.Len())
	}

	// Reply header must be exactly 30 bytes for proto >= 54.
	rep := ReplyHeader{
		Action:           ActReplyPing,
		TransactionID:    42,
		ConnectionID:     req4.ConnectionID,
		ProtocolVersion:  ProtocolVersionBiglyBT,
		VendorID:         VendorIDAelitis,
		Network:          NWBiglyBT,
		TargetInstanceID: 99,
		Flags:            GFNone,
		Flags2:           DefaultFlags2,
		ProcessingTime:   1,
	}
	var rbuf bytes.Buffer
	if err := rep.Encode(&rbuf); err != nil {
		t.Fatalf("Encode rep: %v", err)
	}
	if rbuf.Len() != 30 {
		t.Fatalf("reply header size = %d, want 30", rbuf.Len())
	}
	decRep, err := DecodeReplyHeader(bytes.NewReader(rbuf.Bytes()))
	if err != nil {
		t.Fatalf("Decode rep: %v", err)
	}
	if decRep.Action != ActReplyPing || decRep.ConnectionID != req4.ConnectionID {
		t.Fatalf("decoded reply header mismatch: %+v", decRep)
	}
}

func TestQueryStoreBitmapQuirk(t *testing.T) {
	// Quirk #1: bitmap length must equal `size` bytes (not ceil(size/8)).
	q := QueryStoreReply{
		Size:         10,
		HeaderLength: 2,
		Bitmap:       []byte{0x80, 0x00}, // entry 0 present
		Entries:      [][]byte{{0xaa, 0xbb}},
	}
	var buf bytes.Buffer
	if err := q.Encode(&buf); err != nil {
		t.Fatalf("Encode QueryStoreReply: %v", err)
	}
	// Expected: size(2) + headerLen(1) + bitmap(10) + entry0(2) = 15 bytes.
	if buf.Len() != 15 {
		t.Fatalf("QueryStoreReply len = %d, want 15", buf.Len())
	}
	dec, err := DecodeQueryStoreReply(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("Decode QueryStoreReply: %v", err)
	}
	if len(dec.Bitmap) != 10 || !bytes.Equal(dec.Entries[0], []byte{0xaa, 0xbb}) {
		t.Fatalf("unexpected decoded QueryStoreReply: %+v", dec)
	}
}

func TestLoopbackPingStoreFindValue(t *testing.T) {
	n1, err := NewNode("127.0.0.1", 0, NWBiglyBT)
	if err != nil {
		t.Fatalf("NewNode 1: %v", err)
	}
	defer n1.Close()

	n2, err := NewNode("127.0.0.1", 0, NWBiglyBT)
	if err != nil {
		t.Fatalf("NewNode 2: %v", err)
	}
	defer n2.Close()

	if err := n2.Bootstrap(n1.LocalAddr.UDPAddr(), 2*time.Second); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	var key [20]byte
	key[0] = 0x42
	val := []byte("hello-azdht")
	stored, err := n2.PutValue(key, val, FlagSingleValue, 2*time.Second)
	if err != nil || stored == 0 {
		t.Fatalf("PutValue: stored=%d err=%v", stored, err)
	}

	got, _, err := n1.GetValues(key, FlagSingleValue, 10, 2*time.Second)
	if err != nil || len(got) == 0 {
		t.Fatalf("GetValues: len=%d err=%v", len(got), err)
	}
	if !bytes.Equal(got[0].Value, val) {
		t.Fatalf("got %q, want %q", got[0].Value, val)
	}
}
