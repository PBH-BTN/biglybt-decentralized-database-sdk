package ddb

import (
	"bytes"
	"testing"
	"time"

	"biglybt-sdk/pkg/azdht"
)

func TestDDBPutGet(t *testing.T) {
	n1, err := azdht.NewNode("127.0.0.1", 0, azdht.NWBiglyBT)
	if err != nil {
		t.Fatalf("NewNode 1: %v", err)
	}
	defer n1.Close()

	n2, err := azdht.NewNode("127.0.0.1", 0, azdht.NWBiglyBT)
	if err != nil {
		t.Fatalf("NewNode 2: %v", err)
	}
	defer n2.Close()

	if err := n2.Bootstrap(n1.LocalAddr.UDPAddr(), 2*time.Second); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	c1 := NewClient(n1)
	c2 := NewClient(n2)
	c1.Timeout = 2 * time.Second
	c2.Timeout = 2 * time.Second

	stored, err := c2.Put([]byte("example-key"), []byte("example-value"), azdht.FlagSingleValue)
	if err != nil || stored == 0 {
		t.Fatalf("Put: stored=%d err=%v", stored, err)
	}

	vals, _, err := c1.Get([]byte("example-key"), azdht.FlagSingleValue, 10)
	if err != nil || len(vals) == 0 {
		t.Fatalf("Get: len=%d err=%v", len(vals), err)
	}
	if !bytes.Equal(vals[0].Value, []byte("example-value")) {
		t.Fatalf("got %q, want %q", vals[0].Value, "example-value")
	}
}
