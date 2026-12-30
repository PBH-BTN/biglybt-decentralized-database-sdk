package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"biglybt-sdk/pkg/azdht"
	"biglybt-sdk/pkg/bencode"
	"biglybt-sdk/pkg/comments"
	"biglybt-sdk/pkg/crypto"
	"biglybt-sdk/pkg/ddb"
	"biglybt-sdk/pkg/msgsync"
	"biglybt-sdk/pkg/rating"
	"biglybt-sdk/pkg/tags"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "selftest":
		err = cmdSelftest()
	case "daemon":
		err = cmdDaemon(args)
	case "ping":
		err = cmdPing(args)
	case "ddb-put":
		err = cmdDDBPut(args)
	case "ddb-get":
		err = cmdDDBGet(args)
	case "rating-put":
		err = cmdRatingPut(args)
	case "rating-get":
		err = cmdRatingGet(args)
	case "tags-put":
		err = cmdTagsPut(args)
	case "tags-get":
		err = cmdTagsGet(args)
	case "chat-send":
		err = cmdChatSend(args)
	case "chat-sync":
		err = cmdChatSync(args)
	default:
		printUsage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Usage: biglybt-sdk <command> [flags]
Commands:
  selftest
  daemon      --port <P> [--bootstrap <host:port>] [--channel <name>] [--network <0|4>] [--nick <name>] [--duration <sec>]
  ping        --bootstrap <host:port> [--port <P>] [--network <0|4>]
  ddb-put     --bootstrap <host:port> --key <k> --value <v> [--flags <int>] [--port <P>] [--network <0|4>]
  ddb-get     --bootstrap <host:port> --key <k> [--port <P>] [--network <0|4>]
  rating-put  --bootstrap <host:port> --infohash <40hex> --score <1-5> --nick <n> --comment <c> [--port <P>] [--network <0|4>]
  rating-get  --bootstrap <host:port> --infohash <40hex> [--port <P>] [--network <0|4>]
  tags-put    --bootstrap <host:port> --infohash <40hex> --title <t> --tags <t1,t2> [--port <P>] [--network <0|4>]
  tags-get    --bootstrap <host:port> --infohash <40hex> [--port <P>] [--network <0|4>]
  chat-send   --bootstrap <host:port> --channel <name> --nick <n> --msg <text> [--peer <host:port>] [--port <P>] [--wait <sec>] [--network <0|4>]
  chat-sync   --bootstrap <host:port> --channel <name> [--peer <host:port>] [--port <P>] [--wait <sec>] [--network <0|4>]`)
}

func parseInfoHash(s string) ([20]byte, error) {
	var ih [20]byte
	s = strings.TrimSpace(s)
	if len(s) != 40 {
		return ih, fmt.Errorf("infohash must be 40 hex chars, got %d", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return ih, fmt.Errorf("invalid infohash hex: %w", err)
	}
	copy(ih[:], b)
	return ih, nil
}

func resolveUDP(hostPort string) (*net.UDPAddr, error) {
	if hostPort == "" {
		return nil, errors.New("empty host:port")
	}
	return net.ResolveUDPAddr("udp", hostPort)
}

func startNodeAndBootstrap(port int, network int, bootstrap string) (*azdht.Node, error) {
	node, err := azdht.NewNode("0.0.0.0", port, int32(network))
	if err != nil {
		return nil, err
	}
	if bootstrap != "" {
		addr, err := resolveUDP(bootstrap)
		if err != nil {
			_ = node.Close()
			return nil, err
		}
		if err := node.Bootstrap(addr, 5*time.Second); err != nil {
			_ = node.Close()
			return nil, fmt.Errorf("bootstrap %s: %w", bootstrap, err)
		}
	}
	return node, nil
}

func cmdSelftest() error {
	// 1. Canonical Bencode + azrating BEP vector
	r := rating.Rating{Score: 5, Nick: "Anonymous", Comment: "Clean, fast seed."}
	rEnc, err := r.Encode()
	if err != nil {
		return err
	}
	const wantRating = "d1:c17:Clean, fast seed.1:n9:Anonymous1:si5ee"
	if string(rEnc) != wantRating {
		return fmt.Errorf("rating vector mismatch: got %q, want %q", string(rEnc), wantRating)
	}
	if _, err := bencode.DecodeExact(rEnc); err != nil {
		return fmt.Errorf("bencode decode failed: %w", err)
	}
	agg := rating.ComputeAggregate([]rating.Rating{{Score: 5}, {Score: 5}, {Score: 4}, {Score: 0}})
	if agg.Count != 3 || agg.Mean != 4.6 {
		return fmt.Errorf("rating truncation failed: count=%d mean=%v", agg.Count, agg.Mean)
	}
	fmt.Println("[PASS] Bencode canonical codec & azrating vector")

	// 2. Channel key derivation vectors
	hb := sha1.Sum([]byte(crypto.HandlerBaseKey))
	if !bytes.Equal(hb[:], crypto.HandlerBaseKeyBytes[:]) {
		return errors.New("HandlerBaseKeyBytes mismatch")
	}
	vectors := []struct{ name, listen, peek, sec string }{
		{"BiglyBT: General: Help", "ca96a995fb8c9f0524ee1e0f3100eedd6792e6ed", "ca97a995fb8c9f0524ee1e0f3100eedd6792e6ed", "5486c483a44d935fc80568ecdb671cb4"},
		{"General: Help", "dfd0e6e1a179a786c2a6a6ed0af702fdbd9531f5", "dfd1e6e1a179a786c2a6a6ed0af702fdbd9531f5", "b89f28a2e65166b69149b3363f397fab"},
		{"BiglyBT: General: Announce", "6cfcb4795d7f1a5d19a1688cee31b5be7e455e2a", "6cfdb4795d7f1a5d19a1688cee31b5be7e455e2a", "4d280f4fbcac7fcc2f654dcd0479f4b1"},
		{"BiglyBT: Beta: Chat", "e6b49e17aab005d79a14e71495334f38b239d668", "e6b59e17aab005d79a14e71495334f38b239d668", "c9ce5b1301ef0487c12435915be3c6f6"},
	}
	for _, v := range vectors {
		k := crypto.DeriveChannelKeys([]byte(v.name))
		if hex.EncodeToString(k.DHTListenKey[:]) != v.listen ||
			hex.EncodeToString(k.PeekXferKey[:]) != v.peek ||
			hex.EncodeToString(k.GeneralSecret[:]) != v.sec {
			return fmt.Errorf("channel key vector failed for %q", v.name)
		}
	}
	fmt.Println("[PASS] azmsgsync channel key derivation (4/4 BEP vectors)")

	// 3. prime192v2 ECDSA-SHA1 & ECDH
	curve := crypto.Prime192v2()
	ox, oy := curve.ScalarBaseMult(curve.Params().N.Bytes())
	if ox.Sign() != 0 || oy.Sign() != 0 {
		return errors.New("prime192v2 n*G != O")
	}
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		return err
	}
	pub := kp.PublicKeyBytes()
	if len(pub) != 49 || pub[0] != 0x04 {
		return fmt.Errorf("invalid prime192v2 pubkey len=%d", len(pub))
	}
	msg := []byte("selftest-ecdsa-sha1")
	sig, err := kp.SignSHA1(msg)
	if err != nil {
		return err
	}
	if !crypto.VerifySHA1(pub, msg, sig) {
		return errors.New("prime192v2 ECDSA-SHA1 verify failed")
	}
	fmt.Println("[PASS] prime192v2 curve order (n*G=O), 49B pubkey, ASN.1 DER ECDSA-SHA1")

	// 4. BloomFilterAddOnly
	bf := crypto.NewBloomFilterAddOnly(129)
	item := []byte("msg-id-1")
	bf.Add(item)
	if !bf.Contains(item) {
		return errors.New("BloomFilterAddOnly missing inserted item")
	}
	fmt.Println("[PASS] BloomFilterAddOnly (signed int32 hash, LSB-first packing)")

	// 5. PRUDP header sizes (44B IPv4 / 56B IPv6 / 30B Reply)
	var buf4, buf6, rbuf bytes.Buffer
	rh := azdht.RequestHeader{
		ConnectionID:      azdht.NewConnectionID(),
		Action:            azdht.ActRequestPing,
		TransactionID:     1,
		ProtocolVersion:   azdht.ProtocolVersionBiglyBT,
		Network:           azdht.NWBiglyBT,
		OriginatorVersion: azdht.ProtocolVersionBiglyBT,
		OriginatorAddress: azdht.Address{IP: net.IPv4(127, 0, 0, 1), Port: 6881},
		Flags2:            azdht.DefaultFlags2,
	}
	_ = rh.Encode(&buf4)
	if buf4.Len() != 44 {
		return fmt.Errorf("IPv4 request header size=%d, want 44", buf4.Len())
	}
	rh.OriginatorAddress = azdht.Address{IP: net.ParseIP("2001:db8::1").To16(), Port: 6881}
	_ = rh.Encode(&buf6)
	if buf6.Len() != 56 {
		return fmt.Errorf("IPv6 request header size=%d, want 56", buf6.Len())
	}
	_ = (azdht.ReplyHeader{
		Action:          azdht.ActReplyPing,
		TransactionID:   1,
		ConnectionID:    rh.ConnectionID,
		ProtocolVersion: azdht.ProtocolVersionBiglyBT,
		Network:         azdht.NWBiglyBT,
		Flags2:          azdht.DefaultFlags2,
		ProcessingTime:  1,
	}).Encode(&rbuf)
	if rbuf.Len() != 30 {
		return fmt.Errorf("reply header size=%d, want 30", rbuf.Len())
	}
	fmt.Println("[PASS] PRUDP AzDHT v54/v55 headers (44B IPv4, 56B IPv6, 30B Reply)")

	// 6. 2-node loopback integration test: DDB + Chat + Rating + Tags + Comments
	n1, err := azdht.NewNode("127.0.0.1", 0, azdht.NWBiglyBT)
	if err != nil {
		return err
	}
	defer n1.Close()
	n2, err := azdht.NewNode("127.0.0.1", 0, azdht.NWBiglyBT)
	if err != nil {
		return err
	}
	defer n2.Close()

	if err := n2.Bootstrap(n1.LocalAddr.UDPAddr(), 2*time.Second); err != nil {
		return fmt.Errorf("loopback bootstrap: %w", err)
	}

	c1, c2 := ddb.NewClient(n1), ddb.NewClient(n2)
	c1.Timeout, c2.Timeout = 2*time.Second, 2*time.Second

	// DDB
	if _, err := c2.Put([]byte("loopback-k"), []byte("loopback-v"), azdht.FlagSingleValue); err != nil {
		return fmt.Errorf("loopback ddb put: %w", err)
	}
	vals, _, err := c1.Get([]byte("loopback-k"), azdht.FlagSingleValue, 8)
	if err != nil || len(vals) == 0 || string(vals[0].Value) != "loopback-v" {
		return errors.New("loopback ddb get mismatch")
	}

	// Rating + Tags + Comments
	ih, _ := parseInfoHash("0123456789ABCDEF0123456789ABCDEF01234567")
	ck, ok := comments.ChannelKey("Test ISO", ih, false)
	if !ok {
		return errors.New("comments channel key failed")
	}
	ch1, err := msgsync.NewChannel(n1, ck)
	if err != nil {
		return err
	}
	ch2, err := msgsync.NewChannel(n2, ck)
	if err != nil {
		return err
	}
	ch1.Timeout, ch2.Timeout = 2*time.Second, 2*time.Second

	if _, _, err := comments.PublishRatingAndCrossPost(c2, ch2, ih, rating.Rating{
		Score: 5, Nick: "tester", Comment: "Fast!",
	}, false); err != nil {
		return fmt.Errorf("loopback rating+crosspost: %w", err)
	}
	rAgg, err := rating.Get(c1, ih, 8)
	if err != nil || rAgg.Count != 1 || rAgg.Mean != 5.0 {
		return fmt.Errorf("loopback rating get failed: %+v err=%v", rAgg, err)
	}

	if _, err := tags.Put(c2, ih, tags.AssocRecord{
		Title: "Test ISO", Rand: 7, TargetHash: ih, HasHash: true,
		SourceTags: []string{"linux", "iso", "_hybrid_"}, Bucket: 1, HasBucket: true,
	}); err != nil {
		return fmt.Errorf("loopback tags put: %w", err)
	}
	_, userTags, err := tags.Get(c1, ih, 8)
	if err != nil || len(userTags) != 2 {
		return fmt.Errorf("loopback tags get failed: %v err=%v", userTags, err)
	}

	added, err := ch1.SyncWithPeer(n2.LocalAddr.UDPAddr())
	if err != nil || added != 1 {
		return fmt.Errorf("loopback chat sync failed: added=%d err=%v", added, err)
	}
	msgs := ch1.Messages()
	if len(msgs) != 1 || msgs[0].Payload.Flags == nil || msgs[0].Payload.Flags.Origin != msgsync.OriginRatings {
		return fmt.Errorf("loopback chat cross-post mismatch: %+v", msgs)
	}
	peek, err := ch1.PeekPeer(n2.LocalAddr.UDPAddr())
	if err != nil || peek.MsgCount != 1 {
		return fmt.Errorf("loopback peek failed: %+v err=%v", peek, err)
	}

	fmt.Println("[PASS] 2-node loopback: DDB + azrating + Tag Exchange + Comments/azmsgsync + Peek RPC")
	fmt.Println("SELFTEST: ALL CHECKS PASSED")
	return nil
}

func cmdDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	port := fs.Int("port", 6881, "UDP listen port")
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	channelName := fs.String("channel", crypto.CommunityChatKey, "azmsgsync channel name")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0=AZ_MAIN, 4=BIGLYBT_MAIN)")
	nick := fs.String("nick", "go-sdk-node", "Nickname for status logs")
	duration := fs.Int("duration", 0, "Run duration in seconds (0=until signal)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()

	var ch *msgsync.Channel
	if *channelName != "" {
		ch, err = msgsync.NewChannel(node, *channelName)
		if err != nil {
			return err
		}
		_, _ = ch.Announce()
	}

	fmt.Printf("DAEMON started addr=%s port=%d network=%d nick=%s node_id=%x\n",
		node.LocalAddr.String(), node.Port(), node.Network, *nick, node.NodeID)
	if ch != nil {
		fmt.Printf("CHANNEL listening=%q listen_key=%x peek_key=%x\n",
			ch.UserKey(), ch.Keys.DHTListenKey, ch.Keys.PeekXferKey)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	if *duration > 0 {
		select {
		case <-time.After(time.Duration(*duration) * time.Second):
		case <-sigCh:
		}
	} else {
		<-sigCh
	}
	return nil
}

func cmdPing(args []string) error {
	fs := flag.NewFlagSet("ping", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Target host:port")
	port := fs.Int("port", 0, "Local UDP port")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bootstrap == "" {
		return errors.New("--bootstrap is required")
	}
	node, err := azdht.NewNode("0.0.0.0", *port, int32(*network))
	if err != nil {
		return err
	}
	defer node.Close()
	addr, err := resolveUDP(*bootstrap)
	if err != nil {
		return err
	}
	_, rtt, err := node.Ping(addr, 5*time.Second)
	if err != nil {
		return err
	}
	fmt.Printf("PONG from %s in %v (network=%d proto=%d)\n", addr, rtt, node.Network, node.ProtocolVersion)
	return nil
}

func cmdDDBPut(args []string) error {
	fs := flag.NewFlagSet("ddb-put", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	key := fs.String("key", "", "Raw key string")
	value := fs.String("value", "", "Value string")
	flagsVal := fs.Int("flags", 0, "DHT flags")
	port := fs.Int("port", 0, "Local UDP port")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bootstrap == "" || *key == "" {
		return errors.New("--bootstrap and --key are required")
	}
	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()
	client := ddb.NewClient(node)
	stored, err := client.Put([]byte(*key), []byte(*value), uint16(*flagsVal))
	if err != nil {
		return err
	}
	fmt.Printf("DDB PUT key=%q sha1=%x stored_remote=%d\n", *key, ddb.EncodeKey([]byte(*key)), stored)
	return nil
}

func cmdDDBGet(args []string) error {
	fs := flag.NewFlagSet("ddb-get", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	key := fs.String("key", "", "Raw key string")
	port := fs.Int("port", 0, "Local UDP port")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bootstrap == "" || *key == "" {
		return errors.New("--bootstrap and --key are required")
	}
	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()
	client := ddb.NewClient(node)
	vals, div, err := client.Get([]byte(*key), azdht.FlagSingleValue, 32)
	if err != nil {
		return err
	}
	fmt.Printf("DDB GET key=%q div=%d count=%d\n", *key, div, len(vals))
	for i, v := range vals {
		fmt.Printf("[%d] flags=0x%02x value=%q\n", i, v.Flags, string(v.Value))
	}
	return nil
}

func cmdRatingPut(args []string) error {
	fs := flag.NewFlagSet("rating-put", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	ihStr := fs.String("infohash", "", "40-char hex infohash")
	score := fs.Int("score", 5, "Score 1-5")
	nick := fs.String("nick", "", "Reviewer nickname")
	comment := fs.String("comment", "", "Short comment")
	port := fs.Int("port", 0, "Local UDP port")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ih, err := parseInfoHash(*ihStr)
	if err != nil {
		return err
	}
	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()
	client := ddb.NewClient(node)
	stored, err := rating.Put(client, ih, rating.Rating{Score: *score, Nick: *nick, Comment: *comment})
	if err != nil {
		return err
	}
	fmt.Printf("RATING PUT infohash=%x score=%d stored_remote=%d\n", ih, *score, stored)
	return nil
}

func cmdRatingGet(args []string) error {
	fs := flag.NewFlagSet("rating-get", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	ihStr := fs.String("infohash", "", "40-char hex infohash")
	port := fs.Int("port", 0, "Local UDP port")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ih, err := parseInfoHash(*ihStr)
	if err != nil {
		return err
	}
	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()
	client := ddb.NewClient(node)
	agg, err := rating.Get(client, ih, 32)
	if err != nil {
		return err
	}
	fmt.Printf("RATING GET infohash=%x count=%d mean=%.1f\n", ih, agg.Count, agg.Mean)
	for i, r := range agg.Items {
		fmt.Printf("[%d] score=%d nick=%q comment=%q\n", i, r.Score, r.Nick, r.Comment)
	}
	return nil
}

func cmdTagsPut(args []string) error {
	fs := flag.NewFlagSet("tags-put", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	ihStr := fs.String("infohash", "", "40-char hex infohash")
	title := fs.String("title", "", "Torrent title")
	tagsStr := fs.String("tags", "", "Comma-separated tags")
	port := fs.Int("port", 0, "Local UDP port")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ih, err := parseInfoHash(*ihStr)
	if err != nil {
		return err
	}
	var tagList []string
	for _, t := range strings.Split(*tagsStr, ",") {
		if tt := strings.TrimSpace(t); tt != "" {
			tagList = append(tagList, tt)
		}
	}
	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()
	client := ddb.NewClient(node)
	rec := tags.AssocRecord{
		Title:      *title,
		Rand:       int(time.Now().UnixNano() % 1000),
		TargetHash: ih,
		HasHash:    true,
		SourceTags: tagList,
		Bucket:     1,
		HasBucket:  true,
	}
	stored, err := tags.Put(client, ih, rec)
	if err != nil {
		return err
	}
	fmt.Printf("TAGS PUT infohash=%x title=%q tags=%v stored_remote=%d\n", ih, *title, tagList, stored)
	return nil
}

func cmdTagsGet(args []string) error {
	fs := flag.NewFlagSet("tags-get", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	ihStr := fs.String("infohash", "", "40-char hex infohash")
	port := fs.Int("port", 0, "Local UDP port")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ih, err := parseInfoHash(*ihStr)
	if err != nil {
		return err
	}
	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()
	client := ddb.NewClient(node)
	recs, userTags, err := tags.Get(client, ih, 30)
	if err != nil {
		return err
	}
	fmt.Printf("TAGS GET infohash=%x records=%d user_tags=%v\n", ih, len(recs), userTags)
	for i, rec := range recs {
		fmt.Printf("[%d] title=%q rand=%d source_tags=%v target_tags=%v\n",
			i, rec.Title, rec.Rand, rec.SourceTags, rec.TargetTags)
	}
	return nil
}

func cmdChatSend(args []string) error {
	fs := flag.NewFlagSet("chat-send", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	channelName := fs.String("channel", crypto.CommunityChatKey, "Channel name")
	nick := fs.String("nick", "go-sdk", "Nickname")
	msgText := fs.String("msg", "", "Message text")
	peer := fs.String("peer", "", "Optional peer host:port")
	port := fs.Int("port", 0, "Local UDP port")
	waitSec := fs.Int("wait", 2, "Seconds to stay alive serving sync")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *msgText == "" {
		return errors.New("--msg is required")
	}
	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()
	ch, err := msgsync.NewChannel(node, *channelName)
	if err != nil {
		return err
	}
	msg, err := ch.SendMessage(*nick, *msgText, &msgsync.MessageFlags{Origin: msgsync.OriginUser})
	if err != nil {
		return err
	}
	_, _ = ch.Announce()
	fmt.Printf("CHAT POSTED channel=%q id=%s nick=%q msg=%q\n", *channelName, msg.IDHex(), *nick, *msgText)
	if *peer != "" {
		if paddr, err := resolveUDP(*peer); err == nil {
			_, _ = ch.SyncWithPeer(paddr)
		}
	} else if *bootstrap != "" {
		peers, _ := ch.DiscoverPeers()
		attempts := 0
		for _, p := range peers {
			if p.String() == node.SelfContact().Address.UDPAddr().String() {
				continue
			}
			_, _ = ch.SyncWithPeer(p)
			attempts++
			if attempts == 3 {
				break
			}
		}
	}
	if *waitSec > 0 {
		time.Sleep(time.Duration(*waitSec) * time.Second)
	}
	return nil
}

func cmdChatSync(args []string) error {
	fs := flag.NewFlagSet("chat-sync", flag.ContinueOnError)
	bootstrap := fs.String("bootstrap", "", "Bootstrap host:port")
	channelName := fs.String("channel", crypto.CommunityChatKey, "Channel name")
	peer := fs.String("peer", "", "Peer host:port to sync from")
	port := fs.Int("port", 0, "Local UDP port")
	waitSec := fs.Int("wait", 2, "Seconds to wait")
	network := fs.Int("network", int(azdht.NWBiglyBT), "Network ID (0 or 4)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	node, err := startNodeAndBootstrap(*port, *network, *bootstrap)
	if err != nil {
		return err
	}
	defer node.Close()
	ch, err := msgsync.NewChannel(node, *channelName)
	if err != nil {
		return err
	}
	if *peer != "" {
		paddr, err := resolveUDP(*peer)
		if err != nil {
			return err
		}
		added, err := ch.SyncWithPeer(paddr)
		if err != nil {
			return err
		}
		fmt.Printf("CHAT SYNC peer=%s added=%d\n", paddr, added)
	} else if *bootstrap != "" {
		peers, err := ch.DiscoverPeers()
		if err != nil {
			return err
		}
		for _, p := range peers {
			if added, _ := ch.SyncWithPeer(p); added > 0 {
				break
			}
		}
	} else if *waitSec > 0 {
		time.Sleep(time.Duration(*waitSec) * time.Second)
	}
	msgs := ch.Messages()
	fmt.Printf("MESSAGES count=%d\n", len(msgs))
	for i, m := range msgs {
		fmt.Printf("[%d] id=%s nick=%q msg=%q\n", i, m.IDHex(), m.DisplayName(), m.Payload.Msg)
	}
	return nil
}
