package azdht

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// TransferHandler handles incoming DHTUDPPacketData (ACT_DATA = 1035) calls/reads.
type TransferHandler interface {
	HandleCall(originator *net.UDPAddr, key []byte, data []byte) ([]byte, error)
	HandleRead(originator *net.UDPAddr, key []byte) ([]byte, error)
}

type pendingRPC struct {
	ch chan rawReply
}

type rawReply struct {
	header ReplyHeader
	body   []byte
	addr   *net.UDPAddr
}

type pendingDataTransfer struct {
	mu       sync.Mutex
	total    int
	buf      []byte
	received int
	done     chan []byte
}

// Node is a PRUDP + AzDHT v54/v55 UDP node.
type Node struct {
	advertised      Address
	Network         int32
	ProtocolVersion uint8
	InstanceID      int32
	LocalAddr       Address
	NodeID          [20]byte
	ClockSkewMs     int64

	conn       *net.UDPConn
	spoofGuard *SpoofGuard
	Routing    *RoutingTable
	DB         *DHTDB

	nextTxID  int32
	pendingMu sync.Mutex
	pending   map[int32]*pendingRPC

	xferMu   sync.RWMutex
	handlers map[string]TransferHandler

	dataMu      sync.Mutex
	inTransfers map[string]*pendingDataTransfer

	bootMu         sync.RWMutex
	bootstrapAddrs []*net.UDPAddr

	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup
}

// NewNode binds a UDP socket and starts an AzDHT node.
// Use port 0 for an ephemeral loopback port.
func NewNode(bindHost string, port int, network int32) (*Node, error) {
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	udpAddr := &net.UDPAddr{
		IP:   net.ParseIP(bindHost),
		Port: port,
	}
	if udpAddr.IP == nil {
		udpAddr.IP = net.IPv4zero
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	local := conn.LocalAddr().(*net.UDPAddr)
	proto := DefaultProtocolVersion(network)
	if local.IP == nil || local.IP.IsUnspecified() {
		local.IP = net.IPv4(127, 0, 0, 1)
	}
	nodeID := ComputeNodeID(local.IP, local.Port, proto)

	n := &Node{
		Network:         network,
		ProtocolVersion: proto,
		InstanceID:      rand.Int31(),
		LocalAddr:       AddressFromUDP(local),
		NodeID:          nodeID,
		conn:            conn,
		spoofGuard:      NewSpoofGuard(),
		Routing:         NewRoutingTable(nodeID, KDefault),
		DB:              NewDHTDB(),
		nextTxID:        rand.Int31n(10000) + 1,
		pending:         make(map[int32]*pendingRPC),
		handlers:        make(map[string]TransferHandler),
		inTransfers:     make(map[string]*pendingDataTransfer),
		closed:          make(chan struct{}),
	}
	n.wg.Add(1)
	go n.readLoop()
	return n, nil
}

// Port returns the bound UDP port.
func (n *Node) Port() int {
	return int(n.LocalAddr.Port)
}

// SelfContact returns this node's Contact descriptor.
func (n *Node) advertisedAddr() Address {
	n.bootMu.RLock()
	defer n.bootMu.RUnlock()
	if n.advertised.IP != nil {
		return n.advertised
	}
	return n.LocalAddr
}

func (n *Node) SelfContact() Contact {
	addr := n.advertisedAddr()
	return Contact{
		Type:            CTUDP,
		ProtocolVersion: n.ProtocolVersion,
		Address:         addr,
		NodeID:          ComputeNodeID(addr.IP, int(addr.Port), n.ProtocolVersion),
		HasNodeID:       true,
	}
}

// RegisterTransferHandler registers a TransferHandler for a transfer key (e.g. 20B SHA-1).
func (n *Node) RegisterTransferHandler(transferKey []byte, h TransferHandler) {
	n.xferMu.Lock()
	defer n.xferMu.Unlock()
	n.handlers[hex.EncodeToString(transferKey)] = h
}

// Close shuts down the UDP socket and background reader.
func (n *Node) Close() error {
	var err error
	n.closeOnce.Do(func() {
		close(n.closed)
		err = n.conn.Close()
		n.wg.Wait()
	})
	return err
}

func (n *Node) allocTxID() int32 {
	step := int32(rand.Intn(999) + 1)
	return atomic.AddInt32(&n.nextTxID, step)
}

func (n *Node) makeReqHeader(action int32, txID int32, connID int64) RequestHeader {
	return RequestHeader{
		ConnectionID:         connID,
		Action:               action,
		TransactionID:        txID,
		ProtocolVersion:      n.ProtocolVersion,
		VendorID:             VendorIDAelitis,
		Network:              n.Network,
		OriginatorVersion:    n.ProtocolVersion,
		OriginatorAddress:    n.advertisedAddr(),
		OriginatorInstanceID: n.InstanceID,
		OriginatorTime:       time.Now().UnixMilli(),
		Flags:                GFNone,
		Flags2:               DefaultFlags2,
	}
}

func (n *Node) makeReplyHeader(req RequestHeader, action int32, start time.Time) ReplyHeader {
	elapsed := time.Since(start).Milliseconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	if elapsed > 65535 {
		elapsed = 65535
	}
	return ReplyHeader{
		Action:           action,
		TransactionID:    req.TransactionID,
		ConnectionID:     req.ConnectionID,
		ProtocolVersion:  n.ProtocolVersion,
		VendorID:         VendorIDAelitis,
		Network:          n.Network,
		TargetInstanceID: n.InstanceID,
		Flags:            GFNone,
		Flags2:           DefaultFlags2,
		ProcessingTime:   uint16(elapsed),
	}
}

func (n *Node) sendRequest(addr *net.UDPAddr, action int32, payload func(buf *bytes.Buffer) error, timeout time.Duration) (rawReply, error) {
	txID := n.allocTxID()
	connID := NewConnectionID()
	hdr := n.makeReqHeader(action, txID, connID)

	var buf bytes.Buffer
	if err := hdr.Encode(&buf); err != nil {
		return rawReply{}, err
	}
	if payload != nil {
		if err := payload(&buf); err != nil {
			return rawReply{}, err
		}
	}

	pr := &pendingRPC{ch: make(chan rawReply, 1)}
	n.pendingMu.Lock()
	n.pending[txID] = pr
	n.pendingMu.Unlock()
	defer func() {
		n.pendingMu.Lock()
		delete(n.pending, txID)
		n.pendingMu.Unlock()
	}()

	if _, err := n.conn.WriteToUDP(buf.Bytes(), addr); err != nil {
		return rawReply{}, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-pr.ch:
		return rep, nil
	case <-timer.C:
		return rawReply{}, fmt.Errorf("azdht: RPC %d to %s timed out after %v", action, addr, timeout)
	case <-n.closed:
		return rawReply{}, errors.New("azdht: node closed")
	}
}

func (n *Node) readLoop() {
	defer n.wg.Done()
	buf := make([]byte, MaxPacketSize)
	for {
		m, addr, err := n.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-n.closed:
				return
			default:
				continue
			}
		}
		if m < 16 {
			continue
		}
		pkt := make([]byte, m)
		copy(pkt, buf[:m])
		go n.handlePacket(pkt, addr)
	}
}

func (n *Node) handlePacket(pkt []byte, addr *net.UDPAddr) {
	// Differentiate Request vs Reply by inspecting the Action ID:
	// RequestHeader: connID(8), action(4), txID(4)
	// ReplyHeader:   action(4), txID(4), connID(8)
	first4 := int32(binary.BigEndian.Uint32(pkt[0:4]))
	actionAt8 := int32(binary.BigEndian.Uint32(pkt[8:12]))

	r := bytes.NewReader(pkt)
	if IsRequestAction(actionAt8) && !isReplyAction(first4) {
		hdr, err := DecodeRequestHeader(r)
		if err != nil {
			return
		}
		if hdr.ProtocolVersion >= ProtocolVersionNetworks && hdr.Network != n.Network {
			return
		}
		// Add sender to routing table.
		c := Contact{
			Type:            CTUDP,
			ProtocolVersion: hdr.ProtocolVersion,
			Address:         AddressFromUDP(addr),
		}
		n.Routing.Add(c)
		n.handleRequest(hdr, r, addr)
		return
	}

	if isReplyAction(first4) {
		hdr, err := DecodeReplyHeader(r)
		if err != nil {
			return
		}
		if hdr.ProtocolVersion >= ProtocolVersionNetworks && hdr.Network != n.Network {
			return
		}
		body := make([]byte, r.Len())
		_, _ = r.Read(body)

		n.pendingMu.Lock()
		pr, ok := n.pending[hdr.TransactionID]
		n.pendingMu.Unlock()
		if ok {
			select {
			case pr.ch <- rawReply{header: hdr, body: body, addr: addr}:
			default:
			}
		}
	}
}

func isReplyAction(action int32) bool {
	switch action {
	case ActReplyPing, ActReplyStore, ActReplyFindNode, ActReplyFindValue,
		ActReplyError, ActReplyStats, ActReplyKeyBlock, ActReplyQueryStore:
		return true
	default:
		return false
	}
}

func (n *Node) handleRequest(hdr RequestHeader, r *bytes.Reader, addr *net.UDPAddr) {
	start := time.Now()
	switch hdr.Action {
	case ActRequestPing:
		_, _ = DecodePingRequest(r, hdr.ProtocolVersion, hdr.Network)
		var out bytes.Buffer
		_ = n.makeReplyHeader(hdr, ActReplyPing, start).Encode(&out)
		_ = (PingReply{}).Encode(&out, n.ProtocolVersion, n.Network)
		_, _ = n.conn.WriteToUDP(out.Bytes(), addr)

	case ActRequestFindNode:
		req, err := DecodeFindNodeRequest(r, hdr.ProtocolVersion, hdr.Network)
		if err != nil {
			return
		}
		var target [20]byte
		copy(target[:], req.TargetID)
		contacts := n.Routing.Closest(target, KDefault)
		rep := FindNodeReply{
			RandomID:         n.spoofGuard.RandomIDType1(addr.IP),
			NodeStatus:       NodeStatusRoutable,
			EstimatedDHTSize: int32(n.Routing.Size()),
			Contacts:         contacts,
		}
		var out bytes.Buffer
		_ = n.makeReplyHeader(hdr, ActReplyFindNode, start).Encode(&out)
		_ = rep.Encode(&out, n.ProtocolVersion)
		_, _ = n.conn.WriteToUDP(out.Bytes(), addr)

	case ActRequestFindValue:
		req, err := DecodeFindValueRequest(r)
		if err != nil {
			return
		}
		mv := int(req.MaximumValues)
		if mv == 0 {
			mv = 32
		}
		vals, divType, found := n.DB.Lookup(req.KeyID, mv)
		var rep FindValueReply
		if found {
			rep = FindValueReply{
				IsValue:             true,
				DiversificationType: divType,
				Values:              vals,
			}
		} else {
			var target [20]byte
			copy(target[:], req.KeyID)
			rep = FindValueReply{
				IsValue:  false,
				Contacts: n.Routing.Closest(target, KDefault),
			}
		}
		var out bytes.Buffer
		_ = n.makeReplyHeader(hdr, ActReplyFindValue, start).Encode(&out)
		_ = rep.Encode(&out, n.ProtocolVersion, n.ClockSkewMs)
		_, _ = n.conn.WriteToUDP(out.Bytes(), addr)

	case ActRequestStore:
		req, err := DecodeStoreRequest(r, hdr.ProtocolVersion, n.ClockSkewMs)
		if err != nil {
			return
		}
		if hdr.ProtocolVersion >= ProtocolVersionAntiSpoof && !n.spoofGuard.VerifyRandomIDType1(addr.IP, req.RandomID) {
			return
		}
		div := make([]byte, len(req.Keys))
		for i, k := range req.Keys {
			var vs []TransportValue
			if i < len(req.ValueSets) {
				vs = req.ValueSets[i]
			}
			div[i] = n.DB.Store(k, vs)
		}
		var out bytes.Buffer
		_ = n.makeReplyHeader(hdr, ActReplyStore, start).Encode(&out)
		_ = (StoreReply{Diversify: div}).Encode(&out, n.ProtocolVersion, n.Network)
		_, _ = n.conn.WriteToUDP(out.Bytes(), addr)

	case ActRequestStats:
		req, err := DecodeStatsRequest(r, hdr.ProtocolVersion)
		if err != nil {
			return
		}
		keys, vals, storeBytes, freqDiv, sizeDiv := n.DB.Stats()
		st := OriginalStats{
			VersionString: []byte("BiglyBT-Go-SDK[1.0]"),
			RouterCount:   int32(n.Routing.Size()),
			KeyCount:      keys,
			ValueCount:    vals,
			StoreSize:     storeBytes,
			KeyDivFreq:    freqDiv,
			KeyDivSize:    sizeDiv,
		}
		var out bytes.Buffer
		_ = n.makeReplyHeader(hdr, ActReplyStats, start).Encode(&out)
		_ = (StatsReply{StatsType: req.StatsType, OriginalStats: st}).Encode(&out, n.ProtocolVersion)
		_, _ = n.conn.WriteToUDP(out.Bytes(), addr)

	case ActData:
		dp, err := DecodeDataPacket(r, hdr.ProtocolVersion)
		if err != nil {
			return
		}
		n.handleDataPacket(hdr, dp, addr)
	}
}

func transferSessionKey(transferKey, key []byte) string {
	return fmt.Sprintf("%x:%x", transferKey, key)
}

func (n *Node) handleDataPacket(hdr RequestHeader, dp DataPacket, addr *net.UDPAddr) {
	sessKey := addr.String() + ":" + transferSessionKey(dp.TransferKey, dp.Key)

	if dp.TotalLength < 0 || dp.TotalLength > 1<<20 || dp.StartPosition < 0 {
		return
	}
	switch dp.PacketType {
	case PTWriteReply: // Receipt only; call results arrive as reverse writes.
		return
	case PTReadReply:
		n.dataMu.Lock()
		tr, ok := n.inTransfers[sessKey]
		n.dataMu.Unlock()
		if !ok {
			return
		}
		tr.mu.Lock()
		if len(tr.buf) == 0 && dp.TotalLength >= 0 {
			tr.buf = make([]byte, dp.TotalLength)
			tr.total = int(dp.TotalLength)
		}
		if int(dp.StartPosition)+len(dp.Data) <= len(tr.buf) {
			copy(tr.buf[dp.StartPosition:], dp.Data)
			tr.received += len(dp.Data)
		}
		complete := tr.received >= tr.total
		var full []byte
		if complete {
			full = tr.buf
		}
		tr.mu.Unlock()
		if complete {
			select {
			case tr.done <- full:
			default:
			}
		}

	case PTWriteRequest:
		// Reassemble incoming Call request payload.
		var payload []byte
		if int(dp.StartPosition) == 0 && len(dp.Data) == int(dp.TotalLength) {
			payload = dp.Data
		} else {
			inKey := fmt.Sprintf("in:%s:%s", addr.String(), sessKey)
			n.dataMu.Lock()
			tr, ok := n.inTransfers[inKey]
			if !ok {
				tr = &pendingDataTransfer{
					total: int(dp.TotalLength),
					buf:   make([]byte, dp.TotalLength),
					done:  make(chan []byte, 1),
				}
				n.inTransfers[inKey] = tr
			}
			n.dataMu.Unlock()
			tr.mu.Lock()
			if int(dp.StartPosition)+len(dp.Data) <= len(tr.buf) {
				copy(tr.buf[dp.StartPosition:], dp.Data)
				tr.received += len(dp.Data)
			}
			complete := tr.received >= tr.total
			if complete {
				payload = tr.buf
			}
			tr.mu.Unlock()
			if !complete {
				return
			}
			n.dataMu.Lock()
			delete(n.inTransfers, inKey)
			n.dataMu.Unlock()
		}
		n.dataMu.Lock()
		call := n.inTransfers[sessKey]
		n.dataMu.Unlock()
		var ack bytes.Buffer
		hAck := n.makeReqHeader(ActData, n.allocTxID(), hdr.ConnectionID)
		_ = hAck.Encode(&ack)
		_ = (DataPacket{PacketType: PTWriteReply, TransferKey: dp.TransferKey, Key: dp.Key, Length: int32(len(payload))}).Encode(&ack, n.ProtocolVersion)
		_, _ = n.conn.WriteToUDP(ack.Bytes(), addr)
		if call != nil {
			select {
			case call.done <- payload:
			default:
			}
			return
		}

		n.xferMu.RLock()
		h, ok := n.handlers[hex.EncodeToString(dp.TransferKey)]
		n.xferMu.RUnlock()
		if !ok {
			return
		}
		replyData, err := h.HandleCall(addr, dp.Key, payload)
		if err != nil {
			return
		}
		n.sendDataChunks(addr, NewConnectionID(), PTWriteRequest, dp.TransferKey, dp.Key, replyData)

	case PTReadRequest:
		n.xferMu.RLock()
		h, ok := n.handlers[hex.EncodeToString(dp.TransferKey)]
		n.xferMu.RUnlock()
		if !ok {
			return
		}
		replyData, err := h.HandleRead(addr, dp.Key)
		if err != nil {
			return
		}
		n.sendDataChunks(addr, hdr.ConnectionID, PTReadReply, dp.TransferKey, dp.Key, replyData)
	}
}

func (n *Node) sendDataChunks(addr *net.UDPAddr, connID int64, packetType uint8, transferKey, key, data []byte) {
	total := len(data)
	if total == 0 {
		hdr := n.makeReqHeader(ActData, n.allocTxID(), connID)
		dp := DataPacket{
			PacketType:    packetType,
			TransferKey:   transferKey,
			Key:           key,
			StartPosition: 0,
			Length:        0,
			TotalLength:   0,
			Data:          nil,
		}
		var out bytes.Buffer
		_ = hdr.Encode(&out)
		_ = dp.Encode(&out, n.ProtocolVersion)
		_, _ = n.conn.WriteToUDP(out.Bytes(), addr)
		return
	}
	for offset := 0; offset < total; offset += MaxDataSize {
		end := offset + MaxDataSize
		if end > total {
			end = total
		}
		chunk := data[offset:end]
		hdr := n.makeReqHeader(ActData, n.allocTxID(), connID)
		dp := DataPacket{
			PacketType:    packetType,
			TransferKey:   transferKey,
			Key:           key,
			StartPosition: int32(offset),
			Length:        int32(len(chunk)),
			TotalLength:   int32(total),
			Data:          chunk,
		}
		var out bytes.Buffer
		_ = hdr.Encode(&out)
		_ = dp.Encode(&out, n.ProtocolVersion)
		_, _ = n.conn.WriteToUDP(out.Bytes(), addr)
	}
}

// Call invokes a remote TransferHandler via DHTUDPPacketData PT_WRITE_REQUEST
// and awaits the reassembled reverse PT_WRITE_REQUEST.
func (n *Node) Call(addr *net.UDPAddr, transferKey, key, payload []byte, timeout time.Duration) ([]byte, error) {
	connID := NewConnectionID()
	sessKey := addr.String() + ":" + transferSessionKey(transferKey, key)
	tr := &pendingDataTransfer{done: make(chan []byte, 1)}

	n.dataMu.Lock()
	n.inTransfers[sessKey] = tr
	n.dataMu.Unlock()
	defer func() {
		n.dataMu.Lock()
		delete(n.inTransfers, sessKey)
		n.dataMu.Unlock()
	}()

	n.sendDataChunks(addr, connID, PTWriteRequest, transferKey, key, payload)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case data := <-tr.done:
		return data, nil
	case <-timer.C:
		return nil, fmt.Errorf("azdht: ACT_DATA Call to %s timed out", addr)
	case <-n.closed:
		return nil, errors.New("azdht: node closed")
	}
}

// Read invokes a remote TransferHandler via DHTUDPPacketData PT_READ_REQUEST
// and awaits the reassembled PT_READ_REPLY.
func (n *Node) Read(addr *net.UDPAddr, transferKey, key []byte, timeout time.Duration) ([]byte, error) {
	connID := NewConnectionID()
	sessKey := addr.String() + ":" + transferSessionKey(transferKey, key)
	tr := &pendingDataTransfer{done: make(chan []byte, 1)}

	n.dataMu.Lock()
	n.inTransfers[sessKey] = tr
	n.dataMu.Unlock()
	defer func() {
		n.dataMu.Lock()
		delete(n.inTransfers, sessKey)
		n.dataMu.Unlock()
	}()

	n.sendDataChunks(addr, connID, PTReadRequest, transferKey, key, nil)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case data := <-tr.done:
		return data, nil
	case <-timer.C:
		return nil, fmt.Errorf("azdht: ACT_DATA Read to %s timed out", addr)
	case <-n.closed:
		return nil, errors.New("azdht: node closed")
	}
}

// --- Client RPC Methods ---

// Ping sends ACT_REQUEST_PING to addr and adds it to the routing table on success.
func (n *Node) Ping(addr *net.UDPAddr, timeout time.Duration) (PingReply, time.Duration, error) {
	start := time.Now()
	raw, err := n.sendRequest(addr, ActRequestPing, func(buf *bytes.Buffer) error {
		return (PingRequest{}).Encode(buf, n.ProtocolVersion, n.Network)
	}, timeout)
	if err != nil {
		return PingReply{}, 0, err
	}
	if raw.header.Action == ActReplyError {
		return PingReply{}, 0, fmt.Errorf("azdht: PING returned ERROR")
	}
	rep, err := DecodePingReply(bytes.NewReader(raw.body), raw.header.ProtocolVersion, raw.header.Network)
	if err != nil {
		return PingReply{}, 0, err
	}
	n.Routing.Add(Contact{
		Type:            CTUDP,
		ProtocolVersion: raw.header.ProtocolVersion,
		Address:         AddressFromUDP(addr),
	})
	return rep, time.Since(start), nil
}

// FindNode sends ACT_REQUEST_FIND_NODE to addr and returns the reply (including random_id).
func (n *Node) FindNode(addr *net.UDPAddr, target [20]byte, timeout time.Duration) (FindNodeReply, error) {
	raw, err := n.sendRequest(addr, ActRequestFindNode, func(buf *bytes.Buffer) error {
		return (FindNodeRequest{
			TargetID:         target[:],
			NodeStatus:       NodeStatusRoutable,
			EstimatedDHTSize: int32(n.Routing.Size()),
		}).Encode(buf, n.ProtocolVersion, n.Network)
	}, timeout)
	if err != nil {
		return FindNodeReply{}, err
	}
	if raw.header.Action == ActReplyError {
		return FindNodeReply{}, fmt.Errorf("azdht: FIND_NODE returned ERROR")
	}
	rep, err := DecodeFindNodeReply(bytes.NewReader(raw.body), raw.header.ProtocolVersion)
	if err != nil {
		return FindNodeReply{}, err
	}
	for _, c := range rep.Contacts {
		n.Routing.Add(c)
	}
	return rep, nil
}

// FindValue sends ACT_REQUEST_FIND_VALUE to addr.
func (n *Node) FindValue(addr *net.UDPAddr, key [20]byte, flags uint8, maxValues uint8, timeout time.Duration) (FindValueReply, error) {
	raw, err := n.sendRequest(addr, ActRequestFindValue, func(buf *bytes.Buffer) error {
		return (FindValueRequest{
			KeyID:         key[:],
			Flags:         flags,
			MaximumValues: maxValues,
		}).Encode(buf)
	}, timeout)
	if err != nil {
		return FindValueReply{}, err
	}
	if raw.header.Action == ActReplyError {
		return FindValueReply{}, fmt.Errorf("azdht: FIND_VALUE returned ERROR")
	}
	rep, err := DecodeFindValueReply(bytes.NewReader(raw.body), raw.header.ProtocolVersion)
	if err != nil {
		return FindValueReply{}, err
	}
	for _, c := range rep.Contacts {
		n.Routing.Add(c)
	}
	return rep, nil
}

// Store sends ACT_REQUEST_STORE to addr using the anti-spoof randomID from FIND_NODE.
func (n *Node) Store(addr *net.UDPAddr, randomID int32, key [20]byte, values []TransportValue, timeout time.Duration) (StoreReply, error) {
	raw, err := n.sendRequest(addr, ActRequestStore, func(buf *bytes.Buffer) error {
		return (StoreRequest{
			RandomID:  randomID,
			Keys:      [][]byte{key[:]},
			ValueSets: [][]TransportValue{values},
		}).Encode(buf, n.ProtocolVersion)
	}, timeout)
	if err != nil {
		return StoreReply{}, err
	}
	if raw.header.Action == ActReplyError {
		return StoreReply{}, fmt.Errorf("azdht: STORE returned ERROR")
	}
	return DecodeStoreReply(bytes.NewReader(raw.body), raw.header.ProtocolVersion, raw.header.Network)
}

// Bootstrap contacts seedAddr via FindNode(selfID); public seeds may ignore Ping.
func (n *Node) Bootstrap(seedAddr *net.UDPAddr, timeout time.Duration) error {
	rep, err := n.FindNode(seedAddr, n.NodeID, timeout)
	if err != nil {
		return err
	}
	n.bootMu.Lock()
	found := false
	for _, a := range n.bootstrapAddrs {
		if a.String() == seedAddr.String() {
			found = true
			break
		}
	}
	if !found {
		n.bootstrapAddrs = append(n.bootstrapAddrs, seedAddr)
	}
	n.bootMu.Unlock()
	if !seedAddr.IP.IsLoopback() {
		for i, c := range rep.Contacts {
			if i >= 3 {
				break
			}
			raw, e := n.sendRequest(c.Address.UDPAddr(), ActRequestPing, func(buf *bytes.Buffer) error {
				return (PingRequest{}).Encode(buf, n.ProtocolVersion, n.Network)
			}, probeTimeout(timeout))
			if e != nil || raw.header.Action != ActReplyError {
				continue
			}
			correction, e := DecodeErrorReply(bytes.NewReader(raw.body))
			if e == nil && correction.ErrorType == ETOriginatorAddressWrong {
				n.bootMu.Lock()
				n.advertised = correction.OriginatorAddress
				n.bootMu.Unlock()
				break
			}
		}
	}
	return nil
}

func (n *Node) candidateAddrs(target [20]byte) []*net.UDPAddr {
	seen := make(map[string]bool)
	var out []*net.UDPAddr

	n.bootMu.RLock()
	for _, ba := range n.bootstrapAddrs {
		k := ba.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, ba)
		}
	}
	n.bootMu.RUnlock()

	for _, c := range n.Routing.Closest(target, KDefault) {
		u := c.Address.UDPAddr()
		k := u.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, u)
		}
	}
	return out
}

func probeTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 || timeout > 2*time.Second {
		return 2 * time.Second
	}
	return timeout
}

// RecursiveFindNode performs a bounded iterative Kademlia lookup for target.
func (n *Node) RecursiveFindNode(target [20]byte, maxRounds int, timeout time.Duration) []Contact {
	if maxRounds <= 0 {
		maxRounds = 3
	}
	pt := probeTimeout(timeout)
	queried := make(map[string]bool)
	for round := 0; round < maxRounds; round++ {
		candidates := n.candidateAddrs(target)
		progressed := false
		for _, addr := range candidates {
			addrKey := addr.String()
			if queried[addrKey] {
				continue
			}
			queried[addrKey] = true
			progressed = true
			_, _ = n.FindNode(addr, target, pt)
			if len(queried) >= LookupConcurrencyDefault {
				break
			}
		}
		if !progressed {
			break
		}
	}
	return n.Routing.Closest(target, KDefault)
}

// PutValue performs a Kademlia store for a 20-byte DHT key across closest known nodes
// (plus local DB and bootstrap contacts). Returns the number of remote nodes that acknowledged the store.
func (n *Node) PutValue(key [20]byte, value []byte, flags uint16, timeout time.Duration) (int, error) {
	if len(value) > MaxValueSize {
		return 0, fmt.Errorf("azdht: value size %d exceeds max %d", len(value), MaxValueSize)
	}
	tv := TransportValue{
		Version:            1,
		CreationTime:       time.Now().UnixMilli(),
		Value:              value,
		Originator:         n.SelfContact(),
		Flags:              uint8(flags & 0xFF),
		LifeHours:          8,
		ReplicationControl: 0xFF,
	}
	n.DB.Store(key[:], []TransportValue{tv})

	pt := probeTimeout(timeout)
	_ = n.RecursiveFindNode(key, 1, pt)

	targets := n.candidateAddrs(key)
	stored := 0
	for _, addr := range targets {
		fnRep, err := n.FindNode(addr, key, pt)
		if err != nil {
			continue
		}
		if _, err := n.Store(addr, fnRep.RandomID, key, []TransportValue{tv}, pt); err == nil {
			stored++
			if stored >= MaxRepPerNodeDefault {
				break
			}
		}
	}
	return stored, nil
}

// GetValues queries local DB, bootstrap contacts, and closest known nodes for key.
func (n *Node) GetValues(key [20]byte, flags uint16, maxValues int, timeout time.Duration) ([]TransportValue, uint8, error) {
	var collected []TransportValue
	divType := DTNone
	seen := make(map[string]bool)

	addVals := func(vals []TransportValue) {
		for _, v := range vals {
			sig := hex.EncodeToString(v.Value)
			if !seen[sig] {
				seen[sig] = true
				collected = append(collected, v)
			}
		}
	}

	if localVals, dt, ok := n.DB.Lookup(key[:], maxValues); ok {
		addVals(localVals)
		if dt != DTNone {
			divType = dt
		}
	}

	mv := maxValues
	if mv <= 0 || mv > 255 {
		mv = 32
	}
	pt := probeTimeout(timeout)
	queried := make(map[string]bool)
	for round := 0; round < 2 && len(collected) < mv; round++ {
		targets := n.candidateAddrs(key)
		progressed := false
		for _, addr := range targets {
			ak := addr.String()
			if queried[ak] {
				continue
			}
			queried[ak] = true
			progressed = true
			rep, err := n.FindValue(addr, key, uint8(flags&0xFF), uint8(mv), pt)
			if err != nil {
				continue
			}
			if rep.IsValue {
				addVals(rep.Values)
				if rep.DiversificationType != DTNone {
					divType = rep.DiversificationType
				}
			}
			if len(collected) >= mv {
				break
			}
		}
		// If we already found values from bootstrap/direct nodes, avoid stalling on stale contacts.
		if len(collected) > 0 || !progressed {
			break
		}
	}
	return collected, divType, nil
}
