package com.biglybt.sdk;

import static com.biglybt.sdk.AzDhtCodec.*;

import java.io.*;
import java.net.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Full standalone AzDHT/DDB node with UDP transport, Kademlia routing table,
 * anti-spoof MD5 random_id tokens, local DHTDB with diversification,
 * recursive RPC operations, and ACT_DATA (1035) transfer handler registry.
 */
public final class AzDhtNode implements AutoCloseable {

    public static final int K_DEFAULT = 20;
    public static final int DIV_WIDTH = 10;
    public static final long DEFAULT_TIMEOUT_MS = 5000;
    public static final int LOCAL_DIV_SIZE_LIMIT = 32768;
    public static final int LOCAL_DIV_ENTRIES_LIMIT = 2048;

    public record TransferReply(byte[] data, Runnable acknowledged) {}

    public interface TransferHandler {
        byte[] handleRead(Contact originator, byte[] key);
        byte[] handleWrite(Contact originator, byte[] key, byte[] data);
        default TransferReply handleCall(Contact originator, byte[] key, byte[] data) {
            byte[] reply = handleWrite(originator, key, data);
            return reply == null ? null : new TransferReply(reply, null);
        }
    }

    public record FindNodeResult(int randomId, int nodeStatus, int estimatedSize, List<Contact> contacts) {}
    public record FindValueResult(boolean hasValue, int diversificationType, boolean hasContinuation,
                                  List<TransportValue> values, List<Contact> contacts) {}
    public record StoreResult(byte[] diversifyTypes) {}

    private static final SecureRandom RNG = new SecureRandom();

    private final DatagramSocket socket;
    private final int port;
    private final int network;
    private final int protocolVersion;
    private final int instanceId;
    private final byte[] spoofKey = new byte[16];
    private final AtomicInteger nextTxId = new AtomicInteger(1 + RNG.nextInt(10000));
    private final AtomicLong totalPacketsRecv = new AtomicLong();
    private final AtomicLong totalPacketsSent = new AtomicLong();

    private volatile InetSocketAddress localAdvertisedAddress;
    private volatile boolean running = true;

    private final ConcurrentHashMap<Integer, CompletableFuture<IncomingPacket>> pendingReplies = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Contact> routingTable = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, List<TransportValue>> localDb = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Integer> keyDiversification = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, TransferHandler> transferHandlers = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, TransferSession> pendingTransfers = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ReassemblyBuffer> incomingWrites = new ConcurrentHashMap<>();

    // Only the receive thread handles reverse-write acknowledgements.
    private record Receipt(long created, String session, int length, Runnable callback) {}
    private final Map<Long, Receipt> receipts = new HashMap<>();
    private final Thread recvThread;

    private record IncomingPacket(byte[] raw, InetSocketAddress sender) {}

    private static final class ReassemblyBuffer {
        final byte[] fullData;
        final long created = System.nanoTime();
        final BitSet received = new BitSet();

        ReassemblyBuffer(int totalLength) {
            this.fullData = new byte[totalLength];
        }

        synchronized boolean addChunk(int start, byte[] chunk) {
            int copyLen = Math.min(chunk.length, fullData.length - start);
            if (copyLen > 0) {
                System.arraycopy(chunk, 0, fullData, start, copyLen);
                received.set(start, start + copyLen);
            }
            return received.nextClearBit(0) >= fullData.length;
        }
    }

    private static final class TransferSession {
        final CompletableFuture<byte[]> future = new CompletableFuture<>();
        ReassemblyBuffer buffer;
    }

    public AzDhtNode(int port, int network) throws SocketException {
        this.socket = new DatagramSocket(port);
        this.socket.setSoTimeout(500);
        this.port = socket.getLocalPort();
        this.network = network;
        this.protocolVersion = AzDhtCodec.defaultProtocolVersion(network);
        this.instanceId = RNG.nextInt();
        RNG.nextBytes(spoofKey);
        this.localAdvertisedAddress = network == NW_AZ_MAIN_V6
                ? new InetSocketAddress("::1", this.port)
                : new InetSocketAddress(InetAddress.getLoopbackAddress(), this.port);

        this.recvThread = new Thread(this::receiveLoop, "azdht-recv-" + this.port);
        this.recvThread.setDaemon(true);
        this.recvThread.start();
    }

    public int getPort() {
        return port;
    }

    public int getNetwork() {
        return network;
    }

    public int getProtocolVersion() {
        return protocolVersion;
    }

    public InetSocketAddress getLocalAddress() {
        return localAdvertisedAddress;
    }

    public void setAdvertisedAddress(InetSocketAddress addr) {
        this.localAdvertisedAddress = addr;
    }

    public Contact getSelfContact() {
        return new Contact(CT_UDP, protocolVersion, localAdvertisedAddress);
    }

    public byte[] getNodeId() {
        return AzDhtCodec.getNodeId(localAdvertisedAddress, protocolVersion);
    }

    public void registerTransferHandler(byte[] transferKey, TransferHandler handler) {
        transferHandlers.put(bytesToHex(transferKey), handler);
    }

    public void unregisterTransferHandler(byte[] transferKey) {
        transferHandlers.remove(bytesToHex(transferKey));
    }

    public void addContact(Contact c) {
        if (c == null || c.address() == null) return;
        if (c.address().getPort() == this.port && isLoopbackOrSelf(c.address().getAddress())) {
            return;
        }
        routingTable.put(bytesToHex(c.nodeId()), c);
    }

    private boolean isLoopbackOrSelf(InetAddress addr) {
        return addr != null && (addr.isLoopbackAddress() || addr.equals(localAdvertisedAddress.getAddress()));
    }

    public List<Contact> getKnownContacts() {
        return new ArrayList<>(routingTable.values());
    }

    public List<Contact> findClosestContacts(byte[] targetId, int max) {
        List<Contact> all = new ArrayList<>(routingTable.values());
        all.sort((a, b) -> compareXorDistance(a.nodeId(), b.nodeId(), targetId));
        if (all.size() > max) {
            return all.subList(0, max);
        }
        return all;
    }

    private static int compareXorDistance(byte[] idA, byte[] idB, byte[] target) {
        int len = Math.min(target.length, Math.min(idA.length, idB.length));
        for (int i = 0; i < len; i++) {
            int da = (idA[i] ^ target[i]) & 0xFF;
            int db = (idB[i] ^ target[i]) & 0xFF;
            if (da != db) return Integer.compare(da, db);
        }
        return 0;
    }

    public int nextTransactionId() {
        return nextTxId.addAndGet(1 + RNG.nextInt(999));
    }

    private long nextConnectionId() {
        return RNG.nextLong() | 0x8000000000000000L;
    }

    private RequestHeader makeRequestHeader(int action, int txId, int targetProto) {
        return makeRequestHeader(action, txId, targetProto, nextConnectionId());
    }

    private RequestHeader makeRequestHeader(int action, int txId, int targetProto, long connectionId) {
        int proto = Math.min(protocolVersion, targetProto);
        return new RequestHeader(
            connectionId,
            action,
            txId,
            proto,
            VENDOR_ID_AELITIS,
            network,
            protocolVersion,
            localAdvertisedAddress,
            instanceId,
            System.currentTimeMillis(),
            GF_NONE,
            DEFAULT_FLAGS2
        );
    }

    private ReplyHeader makeReplyHeader(RequestHeader req, int replyAction, long startNanos) {
        int elapsedMs = (int) ((System.nanoTime() - startNanos) / 1_000_000L);
        return new ReplyHeader(
            replyAction,
            req.transactionId(),
            req.connectionId(),
            Math.min(protocolVersion, req.protocolVersion()),
            VENDOR_ID_AELITIS,
            network,
            instanceId,
            GF_NONE,
            DEFAULT_FLAGS2,
            clampProcessingTime(elapsedMs)
        );
    }

    private void sendRaw(byte[] data, InetSocketAddress dest) throws IOException {
        DatagramPacket dp = new DatagramPacket(data, data.length, dest);
        socket.send(dp);
        totalPacketsSent.incrementAndGet();
    }

    private IncomingPacket sendAndWait(byte[] packet, int txId, InetSocketAddress dest, long timeoutMs) throws IOException {
        CompletableFuture<IncomingPacket> fut = new CompletableFuture<>();
        pendingReplies.put(txId, fut);
        try {
            sendRaw(packet, dest);
            return fut.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            throw new IOException("AzDHT RPC timeout after " + timeoutMs + "ms to " + dest, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("AzDHT RPC interrupted", e);
        } catch (ExecutionException e) {
            throw new IOException("AzDHT RPC failed: " + e.getCause(), e.getCause());
        } finally {
            pendingReplies.remove(txId);
        }
    }

    // ---- Public RPC Methods ----

    public long ping(InetSocketAddress target, long timeoutMs) throws IOException {
        return ping(target, timeoutMs, true);
    }

    private long ping(InetSocketAddress target, long timeoutMs, boolean retry) throws IOException {
        long t0 = System.nanoTime();
        int txId = nextTransactionId();
        RequestHeader h = makeRequestHeader(ACT_REQUEST_PING, txId, protocolVersion);
        byte[] pkt = encodePingRequest(h);
        IncomingPacket resp = sendAndWait(pkt, txId, target, timeoutMs);
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(resp.raw()));
        ReplyHeader rh = readReplyHeader(dis);
        if (rh.action() == ACT_REPLY_ERROR) {
            int errType = dis.readInt();
            if (errType == ET_ORIGINATOR_ADDRESS_WRONG) {
                InetSocketAddress seen = readAddress(dis);
                localAdvertisedAddress = seen;
                if (retry) return ping(target, timeoutMs, false);
            }
            throw new IOException("PING returned error type " + errType);
        }
        if (rh.action() != ACT_REPLY_PING) {
            throw new IOException("Unexpected PING reply action: " + rh.action());
        }
        addContact(new Contact(CT_UDP, rh.protocolVersion(), resp.sender()));
        return (System.nanoTime() - t0) / 1_000_000L;
    }

    public FindNodeResult findNode(InetSocketAddress target, byte[] targetId, long timeoutMs) throws IOException {
        int txId = nextTransactionId();
        RequestHeader h = makeRequestHeader(ACT_REQUEST_FIND_NODE, txId, protocolVersion);
        byte[] pkt = encodeFindNodeRequest(h, targetId, NODE_STATUS_ROUTABLE, Math.max(1, routingTable.size()));
        IncomingPacket resp = sendAndWait(pkt, txId, target, timeoutMs);
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(resp.raw()));
        ReplyHeader rh = readReplyHeader(dis);
        if (rh.action() == ACT_REPLY_ERROR) {
            int errType = dis.readInt();
            if (errType == ET_ORIGINATOR_ADDRESS_WRONG) {
                localAdvertisedAddress = readAddress(dis);
            }
            throw new IOException("FIND_NODE returned error type " + errType);
        }
        if (rh.action() != ACT_REPLY_FIND_NODE) {
            throw new IOException("Unexpected FIND_NODE reply action: " + rh.action());
        }
        int proto = rh.protocolVersion();
        int randomId = proto >= 7 ? dis.readInt() : 0;
        int nodeStatus = proto >= 12 ? dis.readInt() : NODE_STATUS_UNKNOWN;
        int estSize = proto >= 13 ? dis.readInt() : 0;
        if (proto >= 10) {
            readVivaldi(dis, proto);
        }
        List<Contact> contacts = readContacts(dis);
        addContact(new Contact(CT_UDP, proto, resp.sender()));
        for (Contact c : contacts) {
            addContact(c);
        }
        return new FindNodeResult(randomId, nodeStatus, estSize, contacts);
    }

    public FindValueResult findValue(InetSocketAddress target, byte[] keyId, int flags, int maxValues, long timeoutMs) throws IOException {
        int txId = nextTransactionId();
        RequestHeader h = makeRequestHeader(ACT_REQUEST_FIND_VALUE, txId, protocolVersion);
        byte[] pkt = encodeFindValueRequest(h, keyId, flags, maxValues);
        IncomingPacket resp = sendAndWait(pkt, txId, target, timeoutMs);
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(resp.raw()));
        ReplyHeader rh = readReplyHeader(dis);
        if (rh.action() == ACT_REPLY_ERROR) {
            throw new IOException("FIND_VALUE returned error type " + dis.readInt());
        }
        if (rh.action() != ACT_REPLY_FIND_VALUE) {
            throw new IOException("Unexpected FIND_VALUE reply action: " + rh.action());
        }
        int proto = rh.protocolVersion();
        boolean hasCont = proto >= 6 && dis.readBoolean();
        boolean isValue = dis.readBoolean();
        if (isValue) {
            int divType = proto >= 6 ? dis.readUnsignedByte() : DT_NONE;
            List<TransportValue> values = readTransportValues(dis, proto, 0);
            return new FindValueResult(true, divType, hasCont, values, Collections.emptyList());
        } else {
            List<Contact> contacts = readContacts(dis);
            if (proto >= 16) {
                readVivaldi(dis, proto);
            }
            for (Contact c : contacts) {
                addContact(c);
            }
            return new FindValueResult(false, DT_NONE, hasCont, Collections.emptyList(), contacts);
        }
    }

    public StoreResult store(InetSocketAddress target, int randomId, byte[] key, List<TransportValue> values, long timeoutMs) throws IOException {
        int txId = nextTransactionId();
        RequestHeader h = makeRequestHeader(ACT_REQUEST_STORE, txId, protocolVersion);
        byte[] pkt = encodeStoreRequest(h, randomId, List.of(key), List.of(values));
        IncomingPacket resp = sendAndWait(pkt, txId, target, timeoutMs);
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(resp.raw()));
        ReplyHeader rh = readReplyHeader(dis);
        if (rh.action() == ACT_REPLY_ERROR) {
            throw new IOException("STORE returned error type " + dis.readInt());
        }
        if (rh.action() != ACT_REPLY_STORE) {
            throw new IOException("Unexpected STORE reply action: " + rh.action());
        }
        byte[] div = rh.protocolVersion() >= 6 ? readByteArray(dis, MAX_KEYS_PER_PACKET) : new byte[0];
        return new StoreResult(div);
    }

    // ---- High-level Recursive Operations ----

    public void bootstrap(InetSocketAddress seed, long timeoutMs) throws IOException {
        // Public bootstrap servers answer FIND_NODE but may ignore PING.
        var peers = findNode(seed, getNodeId(), timeoutMs).contacts();
        if (localAdvertisedAddress.getAddress().isLoopbackAddress()
                && !seed.getAddress().isLoopbackAddress()) {
            for (Contact peer : peers.stream().limit(3).toList()) {
                try {
                    ping(peer.address(), Math.min(timeoutMs, 1500), false);
                } catch (IOException ignored) {
                    // An address correction is itself an error response.
                }
                if (!localAdvertisedAddress.getAddress().isLoopbackAddress()) break;
            }
        }
    }

    public int put(byte[] keyHash, byte[] value, int flags, long timeoutMs) {
        if (value.length > MAX_VALUE_SIZE) {
            throw new IllegalArgumentException("Value size " + value.length + " exceeds MAX_VALUE_SIZE=" + MAX_VALUE_SIZE);
        }
        TransportValue tv = new TransportValue(1, System.currentTimeMillis(), value, getSelfContact(), flags & 0xFF);
        storeLocal(keyHash, tv);

        List<Contact> targets = findClosestContacts(keyHash, K_DEFAULT);
        if (targets.isEmpty()) {
            return 1; // stored locally only
        }

        int storedCount = 0;
        for (Contact c : targets) {
            try {
                FindNodeResult fn = findNode(c.address(), keyHash, timeoutMs);
                store(c.address(), fn.randomId(), keyHash, List.of(tv), timeoutMs);
                storedCount++;
                if (storedCount >= 5) break;
            } catch (IOException ignored) {
                // continue to next contact
            }
        }
        return storedCount;
    }

    public List<TransportValue> get(byte[] keyHash, int flags, int maxValues, long timeoutMs) {
        Map<String, TransportValue> collected = new LinkedHashMap<>();
        // Check local DB first
        List<TransportValue> local = localDb.get(bytesToHex(keyHash));
        if (local != null) {
            synchronized (local) {
                for (TransportValue tv : local) {
                    collected.put(dedupKey(tv), tv);
                }
            }
        }

        Set<String> queried = new HashSet<>();
        long deadline = System.currentTimeMillis() + timeoutMs;

        // Re-rank after each reply so newly discovered closer nodes are queried first.
        for (int round = 0; running && round < 30 && collected.size() < maxValues && System.currentTimeMillis() < deadline; round++) {
            List<Contact> candidates = findClosestContacts(keyHash, 10);
            boolean progressed = false;
            for (Contact c : candidates) {
                String idHex = bytesToHex(c.nodeId());
                if (!queried.add(idHex)) continue;
                progressed = true;
                long rem = Math.max(500, deadline - System.currentTimeMillis());
                try {
                    FindValueResult res = findValue(c.address(), keyHash, flags, maxValues, Math.min(rem, 1500));
                    if (res.hasValue()) {
                        for (TransportValue tv : res.values()) {
                            collected.put(dedupKey(tv), tv);
                        }
                    }
                } catch (IOException ignored) {
                    // try next
                }
                break;
            }
            if (!progressed) break;
        }

        List<TransportValue> result = new ArrayList<>(collected.values());
        if (result.size() > maxValues) {
            return result.subList(0, maxValues);
        }
        return result;
    }

    private static String dedupKey(TransportValue tv) {
        return bytesToHex(sha1(tv.value()));
    }

    // ---- Local DHTDB ----

    public void storeLocal(byte[] keyHash, TransportValue tv) {
        String hex = bytesToHex(keyHash);
        List<TransportValue> list = localDb.computeIfAbsent(hex, k -> Collections.synchronizedList(new ArrayList<>()));
        synchronized (list) {
            String newSig = bytesToHex(sha1(tv.value()));
            list.removeIf(existing -> bytesToHex(sha1(existing.value())).equals(newSig));
            list.add(tv);
            if (list.size() > LOCAL_DIV_ENTRIES_LIMIT) {
                keyDiversification.put(hex, DT_SIZE);
            } else {
                long totalBytes = 0;
                for (TransportValue item : list) totalBytes += item.value().length;
                if (totalBytes > LOCAL_DIV_SIZE_LIMIT) {
                    keyDiversification.put(hex, DT_SIZE);
                }
            }
        }
    }

    public List<TransportValue> getLocal(byte[] keyHash, int maxValues) {
        List<TransportValue> list = localDb.get(bytesToHex(keyHash));
        if (list == null) return Collections.emptyList();
        synchronized (list) {
            int n = Math.min(list.size(), maxValues);
            return new ArrayList<>(list.subList(0, n));
        }
    }

    // ---- ACT_DATA (1035) Transfer Operations ----

    private static String transferSessionKey(InetSocketAddress peer, byte[] transferKey, byte[] key) {
        return peer.getAddress().getHostAddress() + ":" + peer.getPort() + ":" + bytesToHex(transferKey) + ":" + bytesToHex(key);
    }

    /**
     * Performs a DHTUDPPacketData {@code call()} RPC: sends {@code payload} via PT_WRITE_REQUEST
     * and waits for a reverse PT_WRITE_REQUEST. PT_WRITE_REPLY is just an ACK.
     */
    public byte[] dataCall(InetSocketAddress target, byte[] transferKey, byte[] key, byte[] payload, long timeoutMs) throws IOException {
        String sessKey = transferSessionKey(target, transferKey, key);
        TransferSession session = new TransferSession();
        pendingTransfers.put(sessKey, session);
        try {
            sendDataChunks(target, PT_WRITE_REQUEST, transferKey, key, payload);
            return session.future.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            throw new IOException("ACT_DATA call timeout after " + timeoutMs + "ms to " + target, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("ACT_DATA call interrupted", e);
        } catch (ExecutionException e) {
            throw new IOException("ACT_DATA call failed: " + e.getCause(), e.getCause());
        } finally {
            pendingTransfers.remove(sessKey);
        }
    }

    /**
     * Performs a DHTUDPPacketData {@code read()} RPC: sends PT_READ_REQUEST
     * and waits for the responder's PT_READ_REPLY containing the payload.
     */
    public byte[] dataRead(InetSocketAddress target, byte[] transferKey, byte[] key, long timeoutMs) throws IOException {
        String sessKey = transferSessionKey(target, transferKey, key);
        TransferSession session = new TransferSession();
        pendingTransfers.put(sessKey, session);
        try {
            int txId = nextTransactionId();
            RequestHeader h = makeRequestHeader(ACT_DATA, txId, protocolVersion);
            DataPacket pkt = new DataPacket(h, PT_READ_REQUEST, transferKey, key, 0, 0, 0, new byte[0]);
            sendRaw(encodeDataPacket(pkt), target);
            return session.future.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            throw new IOException("ACT_DATA read timeout after " + timeoutMs + "ms to " + target, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("ACT_DATA read interrupted", e);
        } catch (ExecutionException e) {
            throw new IOException("ACT_DATA read failed: " + e.getCause(), e.getCause());
        } finally {
            pendingTransfers.remove(sessKey);
        }
    }

    private void sendDataChunks(InetSocketAddress target, int packetType, byte[] transferKey, byte[] key, byte[] payload) throws IOException {
        sendDataChunks(target, packetType, transferKey, key, payload, nextConnectionId());
    }

    private void sendDataChunks(InetSocketAddress target, int packetType, byte[] transferKey, byte[] key,
                                byte[] payload, long connectionId) throws IOException {
        // The receiver groups all fragments of a write by connection ID.
        int offset = 0;
        do {
            int length = Math.min(MAX_DATA_SIZE, payload.length - offset);
            RequestHeader h = makeRequestHeader(ACT_DATA, nextTransactionId(), protocolVersion, connectionId);
            byte[] chunk = Arrays.copyOfRange(payload, offset, offset + length);
            sendRaw(encodeDataPacket(new DataPacket(h, packetType, transferKey, key,
                    offset, length, payload.length, chunk)), target);
            offset += length;
        } while (offset < payload.length);
    }

    // ---- Receive Loop & Request Dispatch ----

    private void receiveLoop() {
        byte[] buf = new byte[MAX_PACKET_SIZE];
        while (running) {
            try {
                DatagramPacket dp = new DatagramPacket(buf, buf.length);
                socket.receive(dp);
                totalPacketsRecv.incrementAndGet();
                byte[] copy = Arrays.copyOfRange(dp.getData(), dp.getOffset(), dp.getOffset() + dp.getLength());
                InetSocketAddress sender = new InetSocketAddress(dp.getAddress(), dp.getPort());
                handleIncoming(copy, sender);
            } catch (SocketTimeoutException ignored) {
                // loop check
            } catch (SocketException se) {
                if (!running) break;
            } catch (Exception ignored) {
                // malformed packet
            }
        }
    }

    private void handleIncoming(byte[] raw, InetSocketAddress sender) throws IOException {
        if (raw.length < 16) return;
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(raw));
        dis.mark(16);
        long first8 = dis.readLong();
        int second4 = dis.readInt();

        // In Request headers (including ACT_DATA in both directions), offset 8 is action (1024..1038)
        // In Reply headers, offset 0 is action (1025..1039)
        int first4 = (int) (first8 >>> 32);
        if (isRequestAction(second4)) {
            dis.reset();
            RequestHeader req = readRequestHeader(dis);
            if (req.network() != this.network) return;
            if (req.action() == ACT_DATA) {
                handleDataPacket(dis, req, sender);
            } else {
                handleRequest(dis, req, sender);
            }
        } else if (first4 >= 1025 && first4 <= 1039 && !isRequestAction(first4)) {
            int txId = (int) (first8 & 0xFFFFFFFFL);
            CompletableFuture<IncomingPacket> fut = pendingReplies.remove(txId);
            if (fut != null) {
                fut.complete(new IncomingPacket(raw, sender));
            }
        }
    }

    private void handleRequest(DataInputStream dis, RequestHeader req, InetSocketAddress sender) throws IOException {
        long startNanos = System.nanoTime();
        Contact senderContact = new Contact(CT_UDP, req.protocolVersion(), sender);
        addContact(senderContact);

        switch (req.action()) {
            case ACT_REQUEST_PING -> {
                ReplyHeader rh = makeReplyHeader(req, ACT_REPLY_PING, startNanos);
                byte[] reply = encodePingReply(rh, Collections.emptyList(), Collections.emptyList());
                sendRaw(reply, sender);
            }
            case ACT_REQUEST_FIND_NODE -> {
                byte[] targetId = readByteArray(dis, 64);
                int randId = computeRandomIdType1(spoofKey, sender.getAddress().getAddress());
                List<Contact> closest = findClosestContacts(targetId, K_DEFAULT);
                ReplyHeader rh = makeReplyHeader(req, ACT_REPLY_FIND_NODE, startNanos);
                byte[] reply = encodeFindNodeReply(rh, randId, NODE_STATUS_ROUTABLE, Math.max(1, routingTable.size()),
                    Collections.emptyList(), closest);
                sendRaw(reply, sender);
            }
            case ACT_REQUEST_FIND_VALUE -> {
                byte[] keyId = readByteArray(dis, 64);
                int flags = dis.readUnsignedByte();
                int maxVals = dis.readUnsignedByte();
                List<TransportValue> vals = getLocal(keyId, maxVals == 0 ? 32 : maxVals);
                ReplyHeader rh = makeReplyHeader(req, ACT_REPLY_FIND_VALUE, startNanos);
                if (!vals.isEmpty()) {
                    int divType = keyDiversification.getOrDefault(bytesToHex(keyId), DT_NONE);
                    byte[] reply = encodeFindValueReplyValues(rh, false, divType, vals, 0L);
                    sendRaw(reply, sender);
                } else {
                    List<Contact> closest = findClosestContacts(keyId, K_DEFAULT);
                    byte[] reply = encodeFindValueReplyContacts(rh, closest, Collections.emptyList());
                    sendRaw(reply, sender);
                }
            }
            case ACT_REQUEST_STORE -> {
                int randId = req.protocolVersion() >= 7 ? dis.readInt() : 0;
                int expectedRandId = computeRandomIdType1(spoofKey, sender.getAddress().getAddress());
                if (req.protocolVersion() >= 7 && randId != expectedRandId) {
                    ReplyHeader eh = makeReplyHeader(req, ACT_REPLY_ERROR, startNanos);
                    sendRaw(encodeErrorReply(eh, ET_UNKNOWN, null), sender);
                    return;
                }
                List<byte[]> keys = readByteArrayArray(dis, MAX_KEYS_PER_PACKET);
                int numSets = readLength(dis, MAX_VALUES_PER_KEY);
                byte[] divTypes = new byte[keys.size()];
                for (int i = 0; i < Math.min(keys.size(), numSets); i++) {
                    List<TransportValue> vs = readTransportValues(dis, req.protocolVersion(), 0L);
                    for (TransportValue tv : vs) {
                        storeLocal(keys.get(i), tv);
                    }
                    divTypes[i] = (byte) keyDiversification.getOrDefault(bytesToHex(keys.get(i)), DT_NONE).intValue();
                }
                ReplyHeader rh = makeReplyHeader(req, ACT_REPLY_STORE, startNanos);
                sendRaw(encodeStoreReply(rh, divTypes), sender);
            }
            case ACT_REQUEST_STATS -> {
                int statsType = req.protocolVersion() >= 15 ? dis.readInt() : STATS_TYPE_ORIGINAL;
                ReplyHeader rh = makeReplyHeader(req, ACT_REPLY_STATS, startNanos);
                byte[] reply = encodeStatsReply(rh, statsType, localDb.size(), routingTable.size(), routingTable.size(), "BiglyBT-SDK/1.0");
                sendRaw(reply, sender);
            }
            default -> {
                ReplyHeader eh = makeReplyHeader(req, ACT_REPLY_ERROR, startNanos);
                sendRaw(encodeErrorReply(eh, ET_UNKNOWN, null), sender);
            }
        }
    }

    private void handleDataPacket(DataInputStream dis, RequestHeader req, InetSocketAddress sender) throws IOException {
        DataPacket pkt = decodeDataPacket(dis, req);
        String tkHex = bytesToHex(pkt.transferKey());
        String sessKey = transferSessionKey(sender, pkt.transferKey(), pkt.key());
        Contact senderContact = new Contact(CT_UDP, req.protocolVersion(), sender);

        switch (pkt.packetType()) {
            case PT_READ_REQUEST -> {
                TransferHandler handler = transferHandlers.get(tkHex);
                byte[] replyBytes = handler != null ? handler.handleRead(senderContact, pkt.key()) : null;
                if (replyBytes != null) {
                    sendDataChunks(sender, PT_READ_REPLY, pkt.transferKey(), pkt.key(), replyBytes);
                }
            }
            case PT_WRITE_REPLY -> {
                Receipt receipt = receipts.get(req.connectionId());
                if (receipt != null && receipt.session().equals(sessKey) && pkt.startPosition() == 0
                        && pkt.length() == receipt.length()) {
                    receipts.remove(req.connectionId());
                    if (System.nanoTime() - receipt.created() < TimeUnit.SECONDS.toNanos(60))
                        receipt.callback().run();
                }
            }
            case PT_READ_REPLY -> {
                TransferSession session = pendingTransfers.get(sessKey);
                if (session != null && pkt.totalLength() >= 0 && pkt.totalLength() <= 1024 * 1024) {
                    if (pkt.totalLength() == 0) {
                        session.future.complete(new byte[0]);
                    } else {
                        synchronized (session) {
                            if (session.buffer == null) {
                                session.buffer = new ReassemblyBuffer(pkt.totalLength());
                            }
                            if (session.buffer.addChunk(pkt.startPosition(), pkt.data())) {
                                session.future.complete(session.buffer.fullData);
                            }
                        }
                    }
                }
            }
            case PT_WRITE_REQUEST -> {
                TransferHandler handler = transferHandlers.get(tkHex);
                TransferSession call = pendingTransfers.get(sessKey);
                if (handler == null && call == null) return;
                if (pkt.totalLength() <= 0 || pkt.totalLength() > 1024 * 1024
                        || pkt.startPosition() < 0 || pkt.startPosition() > pkt.totalLength() - pkt.data().length) return;
                byte[] fullPayload;
                if (pkt.totalLength() == pkt.data().length && pkt.startPosition() == 0) {
                    fullPayload = pkt.data();
                } else {
                    long now = System.nanoTime();
                    incomingWrites.values().removeIf(b -> now - b.created > TimeUnit.SECONDS.toNanos(30));
                    ReassemblyBuffer buf = incomingWrites.get(sessKey);
                    if (buf == null) {
                        if (incomingWrites.size() >= 32) return;
                        buf = new ReassemblyBuffer(pkt.totalLength());
                        incomingWrites.put(sessKey, buf);
                    }
                    if (buf.fullData.length != pkt.totalLength()) return;
                    if (!buf.addChunk(pkt.startPosition(), pkt.data())) {
                        return; // wait for remaining chunks
                    }
                    incomingWrites.remove(sessKey);
                    fullPayload = buf.fullData;
                }
                RequestHeader local = makeRequestHeader(ACT_DATA, nextTransactionId(), req.protocolVersion());
                RequestHeader header = new RequestHeader(req.connectionId(), ACT_DATA, local.transactionId(),
                        local.protocolVersion(), local.vendorId(), network, protocolVersion, localAdvertisedAddress,
                        instanceId, System.currentTimeMillis(), local.flags(), local.flags2());
                DataPacket ack = new DataPacket(header, PT_WRITE_REPLY, pkt.transferKey(), pkt.key(),
                        0, fullPayload.length, 0, new byte[0]);
                sendRaw(encodeDataPacket(ack), sender);
                if (call != null) {
                    call.future.complete(fullPayload);
                    return;
                }
                TransferReply reply = handler.handleCall(senderContact, pkt.key(), fullPayload);
                if (reply == null) return;
                long id = nextConnectionId();
                if (reply.acknowledged() != null) {
                    long now = System.nanoTime();
                    receipts.values().removeIf(r -> now - r.created() >= TimeUnit.SECONDS.toNanos(60));
                    if (receipts.size() < 256)
                        receipts.put(id, new Receipt(now, sessKey, reply.data().length, reply.acknowledged()));
                }
                sendDataChunks(sender, PT_WRITE_REQUEST, pkt.transferKey(), pkt.key(), reply.data(), id);
            }
        }
    }

    @Override
    public void close() {
        running = false;
        socket.close();
        IOException closed = new IOException("DHT node closed");
        pendingTransfers.values().forEach(session -> session.future.completeExceptionally(closed));
        pendingReplies.values().forEach(future -> future.completeExceptionally(closed));
        try {
            recvThread.join(1000);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }
}

