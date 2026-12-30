package comments

import (
	"testing"
	"time"

	"biglybt-sdk/pkg/azdht"
	"biglybt-sdk/pkg/ddb"
	"biglybt-sdk/pkg/msgsync"
	"biglybt-sdk/pkg/rating"
)

func TestChannelKeyAndCrossPost(t *testing.T) {
	var ih [20]byte
	ih[0] = 0x12
	ih[19] = 0xEF

	if _, ok := ChannelKey("Secret", ih, true); ok {
		t.Fatal("private torrent must not have a comment channel")
	}
	ck, ok := ChannelKey("Ubuntu 24.04", ih, false)
	if !ok {
		t.Fatal("public torrent must have a comment channel")
	}
	if ck != "Download: Ubuntu 24.04 {12000000000000000000000000000000000000EF}" {
		t.Fatalf("unexpected channel key: %q", ck)
	}
	if got := FormatRatingCrossPost(5, ""); got != "Rating: 5" {
		t.Fatalf("got %q", got)
	}
	if got := FormatRatingCrossPost(4, "Fast!"); got != "Rating: 4, Fast!" {
		t.Fatalf("got %q", got)
	}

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

	c2 := ddb.NewClient(n2)
	c2.Timeout = 2 * time.Second
	ch2, err := msgsync.NewChannel(n2, ck)
	if err != nil {
		t.Fatalf("NewChannel: %v", err)
	}
	_, msg, err := PublishRatingAndCrossPost(c2, ch2, ih, rating.Rating{
		Score: 5, Nick: "bob", Comment: "Great release",
	}, false)
	if err != nil {
		t.Fatalf("PublishRatingAndCrossPost: %v", err)
	}
	if msg == nil || msg.Payload.Flags == nil || msg.Payload.Flags.Origin != msgsync.OriginRatings {
		t.Fatalf("expected origin flag 1, got %+v", msg)
	}
	if msg.Payload.Msg != "Rating: 5, Great release" {
		t.Fatalf("unexpected cross-post text: %q", msg.Payload.Msg)
	}
}
