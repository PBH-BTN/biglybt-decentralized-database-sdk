package msgsync

import (
	"testing"
	"time"

	"biglybt-sdk/pkg/azdht"
	"biglybt-sdk/pkg/crypto"
)

func TestTwoNodeChatSyncAndPeek(t *testing.T) {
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

	ch1, err := NewChannel(n1, crypto.CommunityChatKey)
	if err != nil {
		t.Fatalf("NewChannel 1: %v", err)
	}
	ch2, err := NewChannel(n2, crypto.CommunityChatKey)
	if err != nil {
		t.Fatalf("NewChannel 2: %v", err)
	}
	ch1.Timeout = 2 * time.Second
	ch2.Timeout = 2 * time.Second

	if _, err := ch1.SendMessage("alice", "Hello from Go SDK!", &MessageFlags{Origin: OriginUser}); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	added, err := ch2.SyncWithPeer(n1.LocalAddr.UDPAddr())
	if err != nil {
		t.Fatalf("SyncWithPeer: %v", err)
	}
	if added != 1 {
		t.Fatalf("added = %d, want 1", added)
	}
	msgs := ch2.Messages()
	if len(msgs) != 1 || msgs[0].Payload.Msg != "Hello from Go SDK!" || msgs[0].Payload.Nick != "alice" {
		t.Fatalf("unexpected synced messages: %+v", msgs)
	}

	if msgs[0].Contact == nil || msgs[0].DisplayName() != "alice" {
		t.Fatal("missing author contact or nickname")
	}
	var author SyncMessage
	author.PubKey = make([]byte, 49)
	copy(author.PubKey[8:], []byte{0xa5, 0x6c, 0x73})
	if author.DisplayName() != "A56C73" {
		t.Fatal(author.DisplayName())
	}

	// Second sync should deduplicate via Bloom filter and receive 0 new messages.
	added2, err := ch2.SyncWithPeer(n1.LocalAddr.UDPAddr())
	if err != nil {
		t.Fatalf("SyncWithPeer 2: %v", err)
	}
	if added2 != 0 {
		t.Fatalf("expected 0 new messages on re-sync, got %d", added2)
	}

	// Peek RPC should report 1 message.
	peek, err := ch2.PeekPeer(n1.LocalAddr.UDPAddr())
	if err != nil {
		t.Fatalf("PeekPeer: %v", err)
	}
	if peek.MsgCount != 1 {
		t.Fatalf("peek.MsgCount = %d, want 1", peek.MsgCount)
	}
}

func TestForwardedAgeAndBloom(t *testing.T) {
	m := SyncMessage{AgeSecs: 12, Received: time.Now().Add(-5 * time.Second), Signature: []byte("123456789012")}
	if age := m.ToMap()["a"].(int64); age < 17 || age > 18 {
		t.Fatal(age)
	}
	if string(m.bloomKey([]byte("00000000"))) != "\x01\x02\x03\x04\x05\x06\x07\x089012" {
		t.Fatal("wrong signature mask")
	}
}

func TestConversationOrder(t *testing.T) {
	parent := SyncMessage{MsgID: [8]byte{1}, Signature: []byte("abcdefghijklmore"), Received: time.Unix(30, 0)}
	child := SyncMessage{MsgID: [8]byte{2}, Signature: []byte("123456789012more"), Received: time.Unix(10, 0), Payload: ChatPayload{Pre: parent.ConversationID(), Seq: 2}}
	sibling := SyncMessage{MsgID: [8]byte{3}, Signature: []byte("ABCDEFGHIJKLmore"), Received: time.Unix(5, 0), Payload: ChatPayload{Pre: parent.MsgID[:], Seq: 3}}
	got := conversationOrder([]SyncMessage{sibling, child, parent})
	for i, m := range got {
		if m.MsgID[0] != byte(i+1) {
			t.Fatal("late parent or fork order")
		}
	}
	if pre, n := nextLink(got); string(pre) != "ABCDEFGHIJKL" || n != 4 {
		t.Fatal("wrong native link")
	}
	if pre, _ := nextLink(nil); pre != nil {
		t.Fatal("first message should not have pre")
	}
}
