package msgsync

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"biglybt-sdk/pkg/azdht"
	"biglybt-sdk/pkg/bencode"
	"biglybt-sdk/pkg/crypto"
)

const (
	Version             = 5
	MinVersion          = 4
	MaxMessages         = 128
	MaxDeletedMessages  = 128
	MaxNodes            = 128
	MaxMessageSize      = 600
	MaxMessageReplySize = 4096

	RTSyncRequest = 0
	RTSyncReply   = 1
	RTDHRequest   = 2
	RTDHReply     = 3

	StatusOK       = 1
	StatusLoopback = 2

	OriginUser    = 0
	OriginRatings = 1
	OriginSeedReq = 2
	OriginSubs    = 3
	OriginSearch  = 4
)

// MessageFlags corresponds to the BuddyPluginBeta "f" dictionary inside "c".
type MessageFlags struct {
	Status int // "s": 0=normal, 1=quit
	Origin int // "o": 0=user, 1=ratings, 2=seed_req, 3=subs, 4=search
	Flash  int // "f": flash indicator
	Type   int // "t": 0=normal text, 1=/me action
}

// ChatPayload represents the decoded BuddyPluginBeta application payload inside "c".
type ChatPayload struct {
	Msg      string
	Nick     string
	Pre      []byte
	Seq      int64
	HasSeq   bool
	Flags    *MessageFlags
	FriendPK []byte
	TZOffset int64
	HasTZOff bool
}

// Encode encodes ChatPayload to canonical Bencode, verifying <= 600 bytes.
func (p ChatPayload) Encode() ([]byte, error) {
	d := map[string]interface{}{
		"msg":  p.Msg,
		"nick": p.Nick,
	}
	if len(p.Pre) > 0 {
		d["pre"] = p.Pre
	}
	if p.HasSeq {
		d["seq"] = p.Seq
	}
	if p.Flags != nil {
		fm := map[string]interface{}{}
		if p.Flags.Status != 0 {
			fm["s"] = int64(p.Flags.Status)
		}
		if p.Flags.Origin != 0 {
			fm["o"] = int64(p.Flags.Origin)
		}
		if p.Flags.Flash != 0 {
			fm["f"] = int64(p.Flags.Flash)
		}
		if p.Flags.Type != 0 {
			fm["t"] = int64(p.Flags.Type)
		}
		if len(fm) > 0 {
			d["f"] = fm
		}
	}
	if len(p.FriendPK) > 0 {
		d["f_pk"] = p.FriendPK
	}
	if p.HasTZOff {
		d["zo"] = p.TZOffset
	}
	enc, err := bencode.Encode(d)
	if err != nil {
		return nil, err
	}
	if len(enc) > MaxMessageSize {
		return nil, fmt.Errorf("msgsync: payload size %d exceeds MAX_MESSAGE_SIZE %d", len(enc), MaxMessageSize)
	}
	return enc, nil
}

// DecodeChatPayload decodes a BuddyPluginBeta "c" field.
func DecodeChatPayload(data []byte) (ChatPayload, error) {
	d, err := bencode.DecodeDict(data)
	if err != nil {
		return ChatPayload{}, err
	}
	var p ChatPayload
	p.Msg, _ = bencode.GetString(d, "msg")
	p.Nick, _ = bencode.GetString(d, "nick")
	p.Pre, _ = bencode.GetBytes(d, "pre")
	if seq, ok := bencode.GetInt(d, "seq"); ok {
		p.Seq = seq
		p.HasSeq = true
	}
	if fm, ok := bencode.GetDict(d, "f"); ok {
		f := &MessageFlags{}
		if v, ok := bencode.GetInt(fm, "s"); ok {
			f.Status = int(v)
		}
		if v, ok := bencode.GetInt(fm, "o"); ok {
			f.Origin = int(v)
		}
		if v, ok := bencode.GetInt(fm, "f"); ok {
			f.Flash = int(v)
		}
		if v, ok := bencode.GetInt(fm, "t"); ok {
			f.Type = int(v)
		}
		p.Flags = f
	}
	p.FriendPK, _ = bencode.GetBytes(d, "f_pk")
	if zo, ok := bencode.GetInt(d, "zo"); ok {
		p.TZOffset = zo
		p.HasTZOff = true
	}
	return p, nil
}

// SyncMessage represents an azmsgsync message dict.
type SyncMessage struct {
	NodeUID   [8]byte
	MsgID     [8]byte
	Content   []byte
	Control   map[string]interface{}
	Signature []byte
	AgeSecs   int64
	History   []byte
	PubKey    []byte
	Contact   map[string]interface{}
	Received  time.Time
	Payload   ChatPayload
}

// DisplayName keeps the wire nickname intact.
func (m SyncMessage) DisplayName() string {
	if strings.TrimSpace(m.Payload.Nick) != "" {
		return m.Payload.Nick
	}
	if len(m.PubKey) < 11 {
		return "000000"
	}
	return fmt.Sprintf("%X", m.PubKey[8:11])
}

// IDHex returns the hex-encoded 8-byte message ID.
func (m SyncMessage) IDHex() string {
	return hex.EncodeToString(m.MsgID[:])
}

func messageSigningBytes(uid [8]byte, msgID [8]byte, content []byte, control map[string]interface{}) ([]byte, error) {
	var buf bytes.Buffer
	buf.Write(uid[:])
	buf.Write(msgID[:])
	buf.Write(content)
	if len(control) > 0 {
		cb, err := bencode.Encode(control)
		if err != nil {
			return nil, err
		}
		buf.Write(cb)
	}
	return buf.Bytes(), nil
}

// ToMap converts SyncMessage to its wire Bencode dict.
func (m SyncMessage) ToMap() map[string]interface{} {
	uid := make([]byte, 8)
	copy(uid, m.NodeUID[:])
	id := make([]byte, 8)
	copy(id, m.MsgID[:])
	age := m.AgeSecs
	if !m.Received.IsZero() {
		if elapsed := int64(time.Since(m.Received) / time.Second); elapsed > 0 {
			age += elapsed
		}
	}

	d := map[string]interface{}{
		"u": uid,
		"i": id,
		"c": m.Content,
		"s": m.Signature,
		"a": age,
	}
	if len(m.Control) > 0 {
		d["$"] = m.Control
	}
	if len(m.History) > 0 {
		h := m.History
		if len(h) > 80 {
			h = h[:80]
		}
		d["h"] = h
	}
	if len(m.PubKey) > 0 {
		d["p"] = m.PubKey
		if m.Contact != nil {
			d["k"] = m.Contact
		}
	}
	return d
}

// MessageFromMap parses a SyncMessage from a wire Bencode dict and verifies its
// prime192v2 ECDSA-SHA1 signature when the public key is present.
func MessageFromMap(d map[string]interface{}) (SyncMessage, error) {
	var m SyncMessage
	u, ok := bencode.GetBytes(d, "u")
	if !ok || len(u) != 8 {
		return m, errors.New("msgsync: invalid or missing 'u'")
	}
	copy(m.NodeUID[:], u)
	id, ok := bencode.GetBytes(d, "i")
	if !ok || len(id) != 8 {
		return m, errors.New("msgsync: invalid or missing 'i'")
	}
	copy(m.MsgID[:], id)
	c, ok := bencode.GetBytes(d, "c")
	if !ok {
		return m, errors.New("msgsync: missing 'c'")
	}
	if len(c) > MaxMessageSize {
		return m, fmt.Errorf("msgsync: content size %d > %d", len(c), MaxMessageSize)
	}
	m.Content = c
	m.Control, _ = bencode.GetDict(d, "$")
	m.Signature, _ = bencode.GetBytes(d, "s")
	if a, ok := bencode.GetInt(d, "a"); ok {
		m.AgeSecs = a
	}
	m.History, _ = bencode.GetBytes(d, "h")
	m.Contact, _ = bencode.GetDict(d, "k")
	m.PubKey, _ = bencode.GetBytes(d, "p")
	m.Received = time.Now()

	if len(m.PubKey) == 49 && len(m.Signature) > 0 {
		sb, err := messageSigningBytes(m.NodeUID, m.MsgID, m.Content, m.Control)
		if err != nil {
			return m, err
		}
		if !crypto.VerifySHA1(m.PubKey, sb, m.Signature) {
			return m, errors.New("msgsync: ECDSA-SHA1 signature verification failed")
		}
	}
	if p, err := DecodeChatPayload(m.Content); err == nil {
		m.Payload = p
	}
	return m, nil
}

// PeekReply represents the reply to a Peek RPC on peek_xfer_key.
type PeekReply struct {
	TotalNodes     int64
	LiveNodes      int64
	EstimatedNodes int64
	MsgCount       int64
	LastSig        []byte
	LastPubKey     []byte
}

// Channel is a full azmsgsync + BuddyPluginBeta decentralized chat node/client.
type Channel struct {
	Node    *azdht.Node
	Keys    crypto.ChannelKeys
	KeyPair *crypto.KeyPair
	NodeUID [8]byte
	Timeout time.Duration

	mu         sync.RWMutex
	messages   map[string]SyncMessage
	order      []string
	knownPeers map[string]*net.UDPAddr
}

// NewChannel initializes an azmsgsync channel and registers its ACT_DATA handlers on node.
func NewChannel(node *azdht.Node, userKey string) (*Channel, error) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	var uid [8]byte
	if _, err := rand.Read(uid[:]); err != nil {
		return nil, err
	}
	ch := &Channel{
		Node:       node,
		Keys:       crypto.DeriveChannelKeys([]byte(userKey)),
		KeyPair:    kp,
		NodeUID:    uid,
		Timeout:    5 * time.Second,
		messages:   make(map[string]SyncMessage),
		knownPeers: make(map[string]*net.UDPAddr),
	}
	node.RegisterTransferHandler(ch.Keys.DHTListenKey[:], &syncHandler{ch: ch})
	node.RegisterTransferHandler(ch.Keys.PeekXferKey[:], &peekHandler{ch: ch})
	return ch, nil
}

// UserKey returns the UTF-8 channel name.
func (ch *Channel) UserKey() string {
	return string(ch.Keys.UserKey)
}

// DiscoverPeers looks up the DDB-encoded channel key.
func (ch *Channel) DiscoverPeers() ([]*net.UDPAddr, error) {
	vals, _, err := ch.Node.GetValues(sha1.Sum(ch.Keys.DHTListenKey[:]), azdht.FlagSingleValue, 32, ch.Timeout)
	var peers []*net.UDPAddr
	for _, v := range vals {
		peers = append(peers, v.Originator.Address.UDPAddr())
	}
	return peers, err
}

// Announce registers this node under dht_listen_key in the DHT.
func (ch *Channel) Announce() (int, error) {
	uid := make([]byte, 8)
	copy(uid, ch.NodeUID[:])
	val, err := bencode.Encode(map[string]interface{}{"u": uid})
	if err != nil {
		return 0, err
	}
	return ch.Node.PutValue(sha1.Sum(ch.Keys.DHTListenKey[:]), val, azdht.FlagSingleValue, ch.Timeout)
}

// SendMessage creates, signs, and stores a chat message locally.
func (ch *Channel) SendMessage(nick, text string, flags *MessageFlags) (SyncMessage, error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()

	_, tzOff := time.Now().Zone()
	prev, seq := nextLink(ch.orderedLocked())
	payload := ChatPayload{
		Msg:      text,
		Nick:     nick,
		Pre:      prev,
		Seq:      seq,
		HasSeq:   prev != nil,
		Flags:    flags,
		TZOffset: int64(tzOff),
		HasTZOff: true,
	}
	content, err := payload.Encode()
	if err != nil {
		return SyncMessage{}, err
	}

	var msgID [8]byte
	if _, err := rand.Read(msgID[:]); err != nil {
		return SyncMessage{}, err
	}
	sb, err := messageSigningBytes(ch.NodeUID, msgID, content, nil)
	if err != nil {
		return SyncMessage{}, err
	}
	sig, err := ch.KeyPair.SignSHA1(sb)
	if err != nil {
		return SyncMessage{}, err
	}

	msg := SyncMessage{
		NodeUID:   ch.NodeUID,
		MsgID:     msgID,
		Content:   content,
		Signature: sig,
		AgeSecs:   0,
		PubKey:    ch.KeyPair.PublicKeyBytes(),
		Received:  time.Now(),
		Payload:   payload,
	}
	ch.addMessageLocked(msg)
	return msg, nil
}

func (ch *Channel) addMessageLocked(m SyncMessage) bool {
	idHex := m.IDHex()
	if _, exists := ch.messages[idHex]; exists {
		return false
	}
	ch.messages[idHex] = m
	ch.order = append(ch.order, idHex)
	if len(ch.order) > MaxMessages {
		oldest := ch.order[0]
		ch.order = ch.order[1:]
		delete(ch.messages, oldest)
	}
	return true
}

// Messages merges conversation branches across all received batches.
func (ch *Channel) Messages() []SyncMessage {
	ch.mu.RLock()
	defer ch.mu.RUnlock()
	return ch.orderedLocked()
}

func (ch *Channel) orderedLocked() []SyncMessage {
	out := make([]SyncMessage, 0, len(ch.order))
	for _, id := range ch.order {
		if m, ok := ch.messages[id]; ok {
			out = append(out, m)
		}
	}
	return conversationOrder(out)
}

// ConversationID is the BuddyPluginBeta ID, distinct from the wire ID.
func (m SyncMessage) ConversationID() []byte {
	if len(m.Signature) >= 12 {
		return append([]byte(nil), m.Signature[:12]...)
	}
	return m.MsgID[:]
}

func nextLink(history []SyncMessage) ([]byte, int64) {
	var pre []byte
	missing := int64(0)
	for i := len(history) - 1; i >= 0; i-- {
		m := history[i]
		if m.Control != nil {
			continue
		}
		if pre == nil {
			pre = m.ConversationID()
		}
		if n := m.Payload.Seq; n > 0 && n < 1<<63-1-missing {
			return pre, n + missing + 1
		}
		missing++
	}
	if pre == nil {
		return nil, 0
	}
	return pre, missing + 1
}

func conversationOrder(ms []SyncMessage) []SyncMessage {
	ids := map[string]int{}
	children := make([][]int, len(ms))
	linked := make([]bool, len(ms))
	seen := make([]bool, len(ms))
	for i, m := range ms {
		ids[string(m.MsgID[:])] = i
		ids[string(m.ConversationID())] = i
	}
	for i, m := range ms {
		if parent, ok := ids[string(m.Payload.Pre)]; ok {
			children[parent] = append(children[parent], i)
			linked[i] = true
		}
	}
	timeOnly := func(i int) bool { return ms[i].Payload.Seq == 0 && len(ms[i].Payload.Pre) == 0 }
	less := func(i, j int) bool {
		a, b := ms[i], ms[j]
		if !timeOnly(i) && !timeOnly(j) && a.Payload.Seq != b.Payload.Seq {
			return a.Payload.Seq < b.Payload.Seq
		}
		ta, tb := a.Received.UnixMilli()-a.AgeSecs*1000, b.Received.UnixMilli()-b.AgeSecs*1000
		if ta != tb {
			return ta < tb
		}
		return i < j
	}
	// Compare branch heads only. A timestamp-only message cannot be used
	// in a global sequence comparator without violating transitivity.
	merge := func(a, b []int) []int {
		out := make([]int, 0, len(a)+len(b))
		for len(a) > 0 && len(b) > 0 {
			if less(a[0], b[0]) {
				out = append(out, a[0])
				a = a[1:]
			} else {
				out = append(out, b[0])
				b = b[1:]
			}
		}
		return append(append(out, a...), b...)
	}
	var branch func(int) []int
	branch = func(i int) []int {
		seen[i] = true
		var tail []int
		for _, child := range children[i] {
			tail = merge(tail, branch(child))
		}
		return append([]int{i}, tail...)
	}
	var roots, numbered, timed []int
	for i := range ms {
		if !linked[i] && len(children[i]) > 0 {
			roots = merge(roots, branch(i))
		}
	}
	for i := range ms {
		if !seen[i] {
			if timeOnly(i) {
				timed = append(timed, i)
			} else {
				numbered = append(numbered, i)
			}
		}
	}
	for _, part := range [][]int{numbered, timed} {
		sort.Slice(part, func(i, j int) bool { return less(part[i], part[j]) })
	}
	result := make([]SyncMessage, 0, len(ms))
	for _, i := range merge(merge(roots, numbered), timed) {
		result = append(result, ms[i])
	}
	return result
}

// Native MsgSync masks the signature prefix and hashes the entire DER signature.
func (m SyncMessage) bloomKey(salt []byte) []byte {
	key := append([]byte(nil), m.Signature...)
	for i, b := range salt {
		if i >= len(key) {
			break
		}
		key[i] ^= b
	}
	return key
}

func (ch *Channel) buildBloomLocked(salt [8]byte) *crypto.BloomFilterAddOnly {
	size := int32(MaxMessages * 8)
	if size < 1025 {
		size = 1025
	}
	bf := crypto.NewBloomFilterAddOnly(size)
	for _, id := range ch.order {
		if m, ok := ch.messages[id]; ok {
			bf.Add(m.bloomKey(salt[:]))
		}
	}
	return bf
}

func (ch *Channel) encrypt(plain []byte) ([]byte, error) {
	return crypto.EncryptAESCBC(ch.Keys.GeneralSecret[:], plain)
}

func (ch *Channel) decrypt(cipher []byte) ([]byte, error) {
	return crypto.DecryptAESCBC(ch.Keys.GeneralSecret[:], cipher)
}

// SyncWithPeer performs an RT_SYNC_REQUEST / RT_SYNC_REPLY exchange with peer.
// Returns the number of newly received messages.
func (ch *Channel) SyncWithPeer(peer *net.UDPAddr) (int, error) {
	var reqID [6]byte
	_, _ = rand.Read(reqID[:])
	var salt [8]byte
	_, _ = rand.Read(salt[:])

	ch.mu.RLock()
	bf := ch.buildBloomLocked(salt)
	msgCount := len(ch.messages)
	ch.mu.RUnlock()

	uid := make([]byte, 8)
	copy(uid, ch.NodeUID[:])

	reqDict := map[string]interface{}{
		"v": int64(Version),
		"t": int64(RTSyncRequest),
		"u": uid,
		"q": reqID[:],
		"b": bf.ToMap(),
		"r": salt[:],
		"m": int64(msgCount),
		"p": int64(0),
	}
	plainReq, err := bencode.Encode(reqDict)
	if err != nil {
		return 0, err
	}
	encReq, err := ch.encrypt(plainReq)
	if err != nil {
		return 0, err
	}

	var callKey [20]byte
	if _, err := rand.Read(callKey[:]); err != nil {
		return 0, err
	}
	encRep, err := ch.Node.Call(peer, ch.Keys.DHTListenKey[:], callKey[:], encReq, ch.Timeout)
	if err != nil {
		return 0, err
	}
	plainRep, err := ch.decrypt(encRep)
	if err != nil {
		return 0, err
	}
	repDict, err := bencode.DecodeDict(plainRep)
	if err != nil {
		return 0, err
	}
	status, _ := bencode.GetInt(repDict, "s")
	if status == StatusLoopback {
		return 0, nil
	}

	var rawMsgs []interface{}
	if list, ok := bencode.GetList(repDict, "m"); ok {
		rawMsgs = append(rawMsgs, list...)
	}
	if zBytes, ok := bencode.GetBytes(repDict, "z"); ok && len(zBytes) > 0 {
		zr, err := gzip.NewReader(bytes.NewReader(zBytes))
		if err == nil {
			uz, err2 := io.ReadAll(zr)
			_ = zr.Close()
			if err2 == nil {
				if zd, err3 := bencode.DecodeDict(uz); err3 == nil {
					if zl, ok := bencode.GetList(zd, "m"); ok {
						rawMsgs = append(rawMsgs, zl...)
					}
				}
			}
		}
	}

	added := 0
	ch.mu.Lock()
	ch.knownPeers[peer.String()] = peer
	authors := make(map[string][]byte)
	for _, known := range ch.messages {
		authors[string(known.NodeUID[:])] = known.PubKey
	}
	for _, item := range rawMsgs {
		md, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if _, present := md["p"]; !present {
			uid, _ := bencode.GetBytes(md, "u")
			md["p"] = authors[string(uid)]
		}
		m, err := MessageFromMap(md)
		if err != nil {
			continue
		}
		if len(m.PubKey) != 49 || len(m.Signature) == 0 {
			continue
		}
		authors[string(m.NodeUID[:])] = m.PubKey
		if ch.addMessageLocked(m) {
			added++
		}
	}
	ch.mu.Unlock()
	return added, nil
}

// PeekPeer sends a Peek RPC on peek_xfer_key to peer.
func (ch *Channel) PeekPeer(peer *net.UDPAddr) (PeekReply, error) {
	encRep, err := ch.Node.Read(peer, ch.Keys.PeekXferKey[:], ch.Keys.PeekXferKey[:], ch.Timeout)
	if err != nil {
		return PeekReply{}, err
	}
	plainRep, err := ch.decrypt(encRep)
	if err != nil {
		return PeekReply{}, err
	}
	d, err := bencode.DecodeDict(plainRep)
	if err != nil {
		return PeekReply{}, err
	}
	var pr PeekReply
	pr.TotalNodes, _ = bencode.GetInt(d, "t")
	pr.LiveNodes, _ = bencode.GetInt(d, "l")
	pr.EstimatedNodes, _ = bencode.GetInt(d, "e")
	pr.MsgCount, _ = bencode.GetInt(d, "m")
	pr.LastSig, _ = bencode.GetBytes(d, "s")
	pr.LastPubKey, _ = bencode.GetBytes(d, "p")
	return pr, nil
}

type syncHandler struct {
	ch *Channel
}

func (h *syncHandler) HandleCall(originator *net.UDPAddr, key []byte, encData []byte) ([]byte, error) {
	plain, err := h.ch.decrypt(encData)
	if err != nil {
		return nil, err
	}
	req, err := bencode.DecodeDict(plain)
	if err != nil {
		return nil, err
	}
	t, _ := bencode.GetInt(req, "t")
	if t != RTSyncRequest {
		return nil, fmt.Errorf("msgsync: unsupported RPC type %d", t)
	}
	senderUID, _ := bencode.GetBytes(req, "u")
	if len(senderUID) == 8 && bytes.Equal(senderUID, h.ch.NodeUID[:]) {
		rep := map[string]interface{}{
			"t": int64(RTSyncReply),
			"s": int64(StatusLoopback),
			"m": []interface{}{},
		}
		b, _ := bencode.Encode(rep)
		return h.ch.encrypt(b)
	}

	var bf *crypto.BloomFilterAddOnly
	if bm, ok := bencode.GetDict(req, "b"); ok {
		bf, _ = crypto.BloomFilterFromMap(bm)
	}
	salt, _ := bencode.GetBytes(req, "r")

	h.ch.mu.Lock()
	h.ch.knownPeers[originator.String()] = originator
	var missing []map[string]interface{}
	self := h.ch.Node.SelfContact()
	ip := self.Address.IP.To4()
	if ip == nil {
		ip = self.Address.IP.To16()
	}
	contact := map[string]interface{}{"a": []byte(ip), "p": int64(self.Address.Port), "v": int64(self.ProtocolVersion)}
	remaining, omitted := MaxMessageReplySize, 0
	for pass := 0; pass < 2; pass++ {
		for i := range h.ch.order {
			if pass == 0 {
				i = len(h.ch.order) - 1 - i
			}
			id := h.ch.order[i]
			m, ok := h.ch.messages[id]
			if !ok {
				continue
			}
			if bf != nil && len(salt) == 8 {
				if bf.Contains(m.bloomKey(salt)) {
					continue
				}
			}
			local := m.NodeUID == h.ch.NodeUID && bytes.Equal(m.PubKey, h.ch.KeyPair.PublicKeyBytes())
			if local != (pass == 0) {
				continue
			}
			size := len(m.Content)
			if len(m.Control) > 0 {
				ctrl, _ := bencode.Encode(m.Control)
				size += len(ctrl)
			}
			if size > remaining {
				omitted++
				continue
			}
			remaining -= size
			if local {
				m.Contact = contact
			}
			missing = append(missing, m.ToMap())
		}
	}
	h.ch.mu.Unlock()

	rep := map[string]interface{}{
		"t": int64(RTSyncReply),
		"s": int64(StatusOK),
	}
	if omitted > 0 {
		rep["x"] = int64(omitted)
	}
	rawList := make([]interface{}, len(missing))
	for i, mm := range missing {
		rawList[i] = mm
	}
	// If payload is large, compress message list with gzip under "z".
	innerBytes, _ := bencode.Encode(map[string]interface{}{"m": rawList})
	if len(innerBytes) > 512 {
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		_, _ = gw.Write(innerBytes)
		_ = gw.Close()
		rep["m"] = []interface{}{}
		rep["z"] = gzBuf.Bytes()
	} else {
		rep["m"] = rawList
	}

	b, err := bencode.Encode(rep)
	if err != nil {
		return nil, err
	}
	return h.ch.encrypt(b)
}

func (h *syncHandler) HandleRead(originator *net.UDPAddr, key []byte) ([]byte, error) {
	return nil, errors.New("msgsync: read not supported on listen key")
}

type peekHandler struct {
	ch *Channel
}

func (h *peekHandler) HandleCall(originator *net.UDPAddr, key []byte, data []byte) ([]byte, error) {
	return nil, errors.New("msgsync: call not supported on peek key")
}

func (h *peekHandler) HandleRead(originator *net.UDPAddr, key []byte) ([]byte, error) {
	h.ch.mu.RLock()
	msgCount := len(h.ch.messages)
	peerCount := len(h.ch.knownPeers) + 1
	var lastSig, lastPub []byte
	if len(h.ch.order) > 0 {
		last := h.ch.messages[h.ch.order[len(h.ch.order)-1]]
		lastSig = last.Signature
		lastPub = last.PubKey
	}
	h.ch.mu.RUnlock()

	rep := map[string]interface{}{
		"t": int64(peerCount),
		"l": int64(peerCount),
		"e": int64(peerCount),
		"m": int64(msgCount),
	}
	if len(lastSig) > 0 {
		rep["s"] = lastSig
	}
	if len(lastPub) > 0 {
		rep["p"] = lastPub
	}
	b, err := bencode.Encode(rep)
	if err != nil {
		return nil, err
	}
	return h.ch.encrypt(b)
}
