package com.biglybt.sdk;

import com.biglybt.sdk.AzDhtCodec.Contact;
import com.biglybt.sdk.AzDhtCodec.TransportValue;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Complete {@code azmsgsync} + {@code BuddyPluginBeta} decentralized community chat client and server.
 * Supports exact key derivation, AES-128-CBC/PKCS5Padding framing, prime192v2 ECDSA-SHA1 signing/verification,
 * BloomFilterAddOnly sync gossip, gzip-compressed sync replies ("z"), Peek RPC, and bidirectional transfer handling.
 */
public final class MsgSyncChatClient {

    public static final int VERSION = 5;
    public static final int MIN_VERSION = 4;
    public static final int MAX_MESSAGES = 128;
    public static final int MAX_NODES = 128;
    public static final int MAX_MESSAGE_SIZE = 600;
    public static final int MAX_MESSAGE_REPLY_SIZE = 4096;

    public static final int RT_SYNC_REQUEST = 0;
    public static final int RT_SYNC_REPLY = 1;
    public static final int RT_DH_REQUEST = 2;
    public static final int RT_DH_REPLY = 3;

    public static final int STATUS_OK = 1;
    public static final int STATUS_LOOPBACK = 2;

    public static final String HANDLER_BASE_KEY = "com.vuze.plugins.azmsgsync.MsgSyncHandler";
    public static final byte[] HANDLER_BASE_KEY_BYTES = AzDhtCodec.sha1(HANDLER_BASE_KEY.getBytes(StandardCharsets.UTF_8));
    public static final byte[] GENERAL_SECRET_RAND = AzDhtCodec.hexToBytes("779ab8fde440938d58adf5d4a11be1a8");

    private static final SecureRandom RNG = new SecureRandom();

    public record ChannelKeys(byte[] userKey, byte[] dhtListenKey, byte[] peekXferKey, byte[] generalSecret) {}

    public record ChatMessage(
        byte[] nodeUid,
        byte[] messageId,
        byte[] contentBytes,
        byte[] signature,
        int ageSeconds,
        byte[] history,
        byte[] publicKey49,
        Map<String, Object> contactMap,
        Map<String, Object> controlDict
    ) {
        /** BuddyPluginBeta uses a signature prefix for pre, distinct from the wire field i. */
        public byte[] conversationId() {
            return signature != null && signature.length >= 12
                    ? Arrays.copyOf(signature, 12) : messageId.clone();
        }

        byte[] bloomKey(byte[] salt) {
            byte[] key = signature.clone();
            for (int i = 0; i < Math.min(salt.length, key.length); i++) key[i] ^= salt[i];
            return key;
        }

        public String idHex() {
            return AzDhtCodec.bytesToHex(messageId);
        }

        public Map<String, Object> decodePayload() {
            return Bencode.asDict(Bencode.decode(contentBytes));
        }

        public String getMessageText() {
            Map<String, Object> p = decodePayload();
            return p != null ? Bencode.asString(p.get("msg")) : "";
        }

        public String getDisplayName() {
            String nick = getNick();
            return nick.isBlank() ? shortName(publicKey49) : nick;
        }

        public static String shortName(byte[] key) {
            return key == null || key.length < 11 ? "000000"
                : java.util.HexFormat.of().withUpperCase().formatHex(key, 8, 11);
        }

        public String getNick() {
            Map<String, Object> p = decodePayload();
            String n = p != null ? Bencode.asString(p.get("nick")) : null;
            return n != null ? n : "";
        }

        public int getOriginFlag() {
            Map<String, Object> p = decodePayload();
            if (p == null) return 0;
            Map<String, Object> f = Bencode.asDict(p.get("f"));
            return f != null ? Bencode.asInt(f.get("o"), 0) : 0;
        }
    }

    public record SyncReply(int status, List<ChatMessage> messages, boolean moreRemain, Map<String, Object> suggestedNode) {}
    public record PeekReply(int totalNodes, int liveNodes, int estimatedNodes, int msgCount, byte[] lastSig, byte[] lastPubKey) {}

    private final AzDhtNode node;
    private final DdbClient ddb;
    private final ChannelKeys keys;
    private final byte[] nodeUid = new byte[8];
    private final Prime192v2.KeyPair identityKey;
    private final ConcurrentHashMap<String, ChatMessage> messages = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> messageTimestampsMs = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Contact> livePeers = new ConcurrentHashMap<>();
    private final ChatHistory history = new ChatHistory();
    private volatile java.util.function.BiConsumer<AzDhtNode, InetSocketAddress> pullHint;

    /** Called on the UDP receive thread. Queue the pull, never block waiting for it here. */
    public void onPullHint(java.util.function.BiConsumer<AzDhtNode, InetSocketAddress> listener) {
        pullHint = listener;
    }

    public enum Delivery { WAITING, OFFERED, ACKNOWLEDGED, EXPIRED }
    private final Map<String, Delivery> outgoing = new LinkedHashMap<>();

    public synchronized Delivery delivery(ChatMessage m) {
        return outgoing.getOrDefault(m.idHex(), Delivery.EXPIRED);
    }

    private synchronized void acknowledge(List<String> ids) {
        for (String id : ids) outgoing.replace(id, Delivery.ACKNOWLEDGED);
    }

    public MsgSyncChatClient(AzDhtNode node, String channelName) {
        this(node, channelName.getBytes(StandardCharsets.UTF_8));
    }

    public MsgSyncChatClient(AzDhtNode node, byte[] userKey) {
        this.node = node;
        this.ddb = new DdbClient(node);
        this.keys = deriveKeys(userKey);
        RNG.nextBytes(this.nodeUid);
        this.identityKey = Prime192v2.generateKeyPair();
        registerHandlers(node);
    }

    public ChannelKeys getKeys() {
        return keys;
    }

    public byte[] getNodeUid() {
        return nodeUid.clone();
    }

    public Prime192v2.KeyPair getIdentityKey() {
        return identityKey;
    }

    public static ChannelKeys deriveKeys(String channelName) {
        return deriveKeys(channelName.getBytes(StandardCharsets.UTF_8));
    }

    public static ChannelKeys deriveKeys(byte[] userKey) {
        byte[] listenKey = AzDhtCodec.xor(AzDhtCodec.sha1(userKey), HANDLER_BASE_KEY_BYTES);
        byte[] peekKey = listenKey.clone();
        peekKey[1] ^= 0x01;

        byte[] gs = GENERAL_SECRET_RAND.clone();
        for (int i = 0; i < userKey.length; i++) {
            gs[i % 16] ^= userKey[i];
        }
        byte[] generalSecret = Arrays.copyOf(AzDhtCodec.sha1(gs), 16);
        return new ChannelKeys(userKey.clone(), listenKey, peekKey, generalSecret);
    }

    // ---- AES-128-CBC / PKCS5Padding Envelope ----

    public static byte[] encryptEnvelope(byte[] key, byte[] plaintext) {
        try {
            byte[] iv = new byte[16];
            RNG.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            byte[] ct = cipher.doFinal(plaintext);
            byte[] out = new byte[16 + ct.length];
            System.arraycopy(iv, 0, out, 0, 16);
            System.arraycopy(ct, 0, out, 16, ct.length);
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("AES-CBC encrypt failed", e);
        }
    }

    public static byte[] decryptEnvelope(byte[] key, byte[] wirePayload) {
        if (wirePayload == null || wirePayload.length < 32) {
            throw new IllegalArgumentException("Encrypted envelope too short: " + (wirePayload == null ? 0 : wirePayload.length));
        }
        try {
            byte[] iv = Arrays.copyOfRange(wirePayload, 0, 16);
            byte[] ct = Arrays.copyOfRange(wirePayload, 16, wirePayload.length);
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return cipher.doFinal(ct);
        } catch (Exception e) {
            throw new IllegalStateException("AES-CBC decrypt failed", e);
        }
    }

    // ---- Gzip Helper ----

    public static byte[] gzip(byte[] data) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            try (GZIPOutputStream gos = new GZIPOutputStream(bos)) {
                gos.write(data);
            }
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] gunzip(byte[] data) {
        try (GZIPInputStream gis = new GZIPInputStream(new ByteArrayInputStream(data));
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[1024];
            int n;
            while ((n = gis.read(buf)) >= 0) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // ---- Message Signing & Verification ----

    public static byte[] buildSignatureInput(byte[] nodeUid, byte[] msgId, byte[] contentBytes, byte[] controlBytes) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(16 + contentBytes.length + (controlBytes == null ? 0 : controlBytes.length));
        bos.writeBytes(nodeUid);
        bos.writeBytes(msgId);
        bos.writeBytes(contentBytes);
        if (controlBytes != null) {
            bos.writeBytes(controlBytes);
        }
        return bos.toByteArray();
    }

    public static boolean verifyMessageSignature(ChatMessage msg) {
        if (msg.publicKey49() == null || msg.signature() == null) return false;
        byte[] ctrlBytes = msg.controlDict() != null ? Bencode.encode(msg.controlDict()) : null;
        byte[] signInput = buildSignatureInput(msg.nodeUid(), msg.messageId(), msg.contentBytes(), ctrlBytes);
        return Prime192v2.verifySha1(msg.publicKey49(), signInput, msg.signature());
    }

    // ---- BuddyPluginBeta Application Payload ----

    public static byte[] encodeBuddyPayload(String msgText, String nick, byte[] prevMsgId, Integer seq,
                                            Integer originFlag, Boolean isAction, boolean includeTimezone) {
        return encodePayload(msgText, nick, prevMsgId, seq, originFlag, isAction, includeTimezone);
    }

    private static byte[] encodePayload(String msgText, String nick, byte[] prevMsgId, Number seq,
                                        Integer originFlag, Boolean isAction, boolean includeTimezone) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("msg", msgText == null ? "" : msgText);
        if (nick != null && !nick.isEmpty()) {
            payload.put("nick", nick);
        }
        if (prevMsgId != null) {
            payload.put("pre", prevMsgId);
        }
        if (seq != null) {
            payload.put("seq", seq.longValue());
        }
        if (originFlag != null || isAction != null) {
            Map<String, Object> flags = new LinkedHashMap<>();
            if (originFlag != null) flags.put("o", originFlag.longValue());
            if (isAction != null && isAction) flags.put("t", 1L);
            if (!flags.isEmpty()) payload.put("f", flags);
        }
        if (includeTimezone) {
            int offsetSec = ZonedDateTime.now().getOffset().getTotalSeconds();
            payload.put("zo", (long) offsetSec);
        }
        byte[] encoded = Bencode.encode(payload);
        if (encoded.length > MAX_MESSAGE_SIZE) {
            throw new IllegalArgumentException("BuddyPluginBeta payload length " + encoded.length + " exceeds MAX_MESSAGE_SIZE=" + MAX_MESSAGE_SIZE);
        }
        return encoded;
    }

    public synchronized ChatMessage postMessage(String nick, String text, Integer originFlag) {
        var link = history.nextLink();
        byte[] content = encodePayload(text, nick, link.previous(), link.sequence(), originFlag, false, true);
        byte[] msgId = new byte[8];
        RNG.nextBytes(msgId);
        byte[] signInput = buildSignatureInput(nodeUid, msgId, content, null);
        byte[] sig = Prime192v2.signSha1(identityKey.privateD(), signInput);

        Map<String, Object> contactMap = encodeContactMap(node.getSelfContact());
        ChatMessage msg = new ChatMessage(
            nodeUid.clone(),
            msgId,
            content,
            sig,
            0,
            new byte[0],
            identityKey.publicKey49(),
            contactMap,
            null
        );
        if (outgoing.size() >= 512) outgoing.remove(outgoing.keySet().iterator().next());
        outgoing.put(msg.idHex(), Delivery.WAITING);
        addLocalMessage(msg);
        return msg;
    }

    public synchronized void addLocalMessage(ChatMessage msg) {
        String idHex = msg.idHex();
        if (messages.size() >= MAX_MESSAGES && !messages.containsKey(idHex)) {
            // evict oldest
            String oldestKey = null;
            long oldestTs = Long.MAX_VALUE;
            for (Map.Entry<String, Long> e : messageTimestampsMs.entrySet()) {
                if (e.getValue() < oldestTs) {
                    oldestTs = e.getValue();
                    oldestKey = e.getKey();
                }
            }
            if (oldestKey != null) {
                messages.remove(oldestKey);
                outgoing.replace(oldestKey, Delivery.WAITING, Delivery.EXPIRED);
                outgoing.replace(oldestKey, Delivery.OFFERED, Delivery.EXPIRED);
                messageTimestampsMs.remove(oldestKey);
            }
        }
        history.add(msg, System.currentTimeMillis() - Math.max(0, msg.ageSeconds()) * 1000L, messages.keySet());
        messageTimestampsMs.putIfAbsent(idHex, history.timeOf(msg));
        messages.putIfAbsent(idHex, msg);
    }

    /** Local send time, or the remote creation time estimated once from the sync age. */
    public synchronized long getMessageTimeMillis(ChatMessage message) {
        return history.timeOf(message);
    }

    /** Display history (up to 512 messages), across all sync batches. */
    public synchronized List<ChatMessage> getHistory(boolean chronological) {
        return history.snapshot(chronological);
    }

    /** Messages still available for transfer, in conversation order. */
    public synchronized List<ChatMessage> getMessages() {
        var result = new ArrayList<ChatMessage>();
        for (var m : history.snapshot(false)) {
            if (messages.containsKey(m.idHex())) result.add(m);
        }
        return result;
    }

    // ---- Channel DHT Registration & Discovery ----

    // DDB hashes the listen key for routing. ACT_DATA uses the original transfer key.
    public int registerInDht(long timeoutMs) {
        return registerInDht(node, timeoutMs);
    }

    public int registerInDht(AzDhtNode transport, long timeoutMs) {
        Map<String, Object> val = new LinkedHashMap<>();
        val.put("u", nodeUid.clone());
        return new DdbClient(transport).put(keys.dhtListenKey(), Bencode.encode(val), AzDhtCodec.FLAG_SINGLE_VALUE, timeoutMs);
    }

    public List<Contact> discoverPeers(long timeoutMs) {
        List<TransportValue> vals = ddb.get(keys.dhtListenKey(), AzDhtCodec.FLAG_SINGLE_VALUE, 32, timeoutMs);
        List<Contact> peers = new ArrayList<>();
        for (TransportValue tv : vals) {
            if (tv.originator() != null) {
                peers.add(tv.originator());
            }
        }
        return peers;
    }

    // ---- Message Dict Encoding / Decoding ----

    public static Map<String, Object> toMessageDict(ChatMessage m, long createdMs) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("u", m.nodeUid());
        d.put("i", m.messageId());
        d.put("c", m.contentBytes());
        if (m.controlDict() != null) d.put("$", m.controlDict());
        d.put("s", m.signature());
        int age = (int) Math.max(0, (System.currentTimeMillis() - createdMs) / 1000L);
        d.put("a", (long) age);
        d.put("h", m.history() == null ? new byte[0] : m.history());
        if (m.publicKey49() != null) d.put("p", m.publicKey49());
        if (m.contactMap() != null) d.put("k", m.contactMap());
        return d;
    }

    public static ChatMessage fromMessageDict(Map<String, Object> d) {
        byte[] u = Bencode.asBytes(d.get("u"));
        byte[] i = Bencode.asBytes(d.get("i"));
        byte[] c = Bencode.asBytes(d.get("c"));
        byte[] s = Bencode.asBytes(d.get("s"));
        int a = Bencode.asInt(d.get("a"), 0);
        byte[] h = Bencode.asBytes(d.get("h"));
        byte[] p = Bencode.asBytes(d.get("p"));
        Map<String, Object> k = Bencode.asDict(d.get("k"));
        Map<String, Object> ctrl = Bencode.asDict(d.get("$"));
        return new ChatMessage(u, i, c, s, a, h == null ? new byte[0] : h, p, k, ctrl);
    }

    public static Map<String, Object> encodeContactMap(Contact c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("v", (long) c.protocolVersion());
        m.put("p", (long) c.address().getPort());
        m.put("a", c.address().getAddress().getAddress());
        return m;
    }

    // ---- Server Handlers ----

    /** Share one channel identity and history across independent DHT transports. */
    public void registerHandlers(AzDhtNode node) {
        node.registerTransferHandler(keys.dhtListenKey(), new AzDhtNode.TransferHandler() {
            @Override
            public byte[] handleRead(Contact originator, byte[] key) {
                return null;
            }

            @Override
            public byte[] handleWrite(Contact originator, byte[] key, byte[] encryptedData) {
                var reply = handleCall(originator, key, encryptedData);
                return reply == null ? null : reply.data();
            }

            @Override
            public AzDhtNode.TransferReply handleCall(Contact originator, byte[] key, byte[] encryptedData) {
                try {
                    livePeers.put(originator.address().toString(), originator);
                    byte[] plain = decryptEnvelope(keys.generalSecret(), encryptedData);
                    Map<String, Object> req = Bencode.asDict(Bencode.decode(plain));
                    if (req == null) return null;
                    int type = Bencode.asInt(req.get("t"), -1);
                    if (type == RT_SYNC_REQUEST) {
                        return handleSyncRequest(node, originator, req);
                    }
                    return null;
                } catch (Exception e) {
                    return null;
                }
            }
        });

        node.registerTransferHandler(keys.peekXferKey(), new AzDhtNode.TransferHandler() {
            @Override
            public byte[] handleRead(Contact originator, byte[] key) {
                return handlePeekRequest();
            }

            @Override
            public byte[] handleWrite(Contact originator, byte[] key, byte[] encryptedData) {
                return handlePeekRequest();
            }
        });
    }

    private synchronized AzDhtNode.TransferReply handleSyncRequest(AzDhtNode node, Contact originator, Map<String, Object> req) {
        byte[] senderUid = Bencode.asBytes(req.get("u"));
        int status = (senderUid != null && Arrays.equals(senderUid, nodeUid)) ? STATUS_LOOPBACK : STATUS_OK;

        Map<String, Object> bfMap = Bencode.asDict(req.get("b"));
        byte[] salt = Bencode.asBytes(req.get("r"));
        BloomFilterAddOnly bf = bfMap != null ? BloomFilterAddOnly.fromBencodeMap(bfMap) : null;

        List<Map<String, Object>> toSend = new ArrayList<>();
        List<String> included = new ArrayList<>();
        var candidates = getMessages();
        Collections.reverse(candidates);
        // Send our new messages before old backfill, even for a peer with an empty filter.
        candidates.sort(Comparator.comparing(m -> !Arrays.equals(m.nodeUid(), nodeUid)));
        int bytes = 0, remaining = 0;
        for (ChatMessage m : candidates) {
            if (bf != null && salt != null && bf.contains(m.bloomKey(salt))) continue;
            int size = m.contentBytes().length + (m.controlDict() == null ? 0 : Bencode.encode(m.controlDict()).length);
            if (bytes + size > MAX_MESSAGE_REPLY_SIZE) { remaining++; continue; }
            bytes += size;
            var dict = toMessageDict(m, history.timeOf(m));
            if (Arrays.equals(m.nodeUid(), nodeUid)) {
                // A dual-stack sender must supply a contact on the requesting transport.
                dict.put("k", encodeContactMap(node.getSelfContact()));
                if (status == STATUS_OK && !originator.address().equals(node.getLocalAddress())
                        && outgoing.containsKey(m.idHex()) && delivery(m) != Delivery.ACKNOWLEDGED) {
                    included.add(m.idHex());
                }
            }
            toSend.add(dict);
        }
        Collections.reverse(toSend);

        var listener = pullHint;
        int common = candidates.size() - remaining - toSend.size();
        if (status == STATUS_OK && listener != null && Bencode.asInt(req.get("m"), 0) > common)
            listener.accept(node, originator.address());

        Map<String, Object> reply = new LinkedHashMap<>();
        reply.put("t", (long) RT_SYNC_REPLY);
        reply.put("s", (long) status);

        byte[] uncompressed = Bencode.encode(Map.of("m", toSend));
        if (uncompressed.length > 512) {
            reply.put("z", gzip(uncompressed));
        } else {
            reply.put("m", toSend);
        }
        if (remaining > 0) reply.put("x", (long) remaining);

        Map<String, Object> nodeInfo = new LinkedHashMap<>();
        nodeInfo.put("u", nodeUid.clone());
        nodeInfo.put("c", encodeContactMap(node.getSelfContact()));
        reply.put("n", nodeInfo);

        byte[] data = encryptEnvelope(keys.generalSecret(), Bencode.encode(reply));
        for (String id : included) outgoing.replace(id, Delivery.WAITING, Delivery.OFFERED);
        return new AzDhtNode.TransferReply(data, included.isEmpty() ? null : () -> acknowledge(included));
    }

    private byte[] handlePeekRequest() {
        Map<String, Object> reply = new LinkedHashMap<>();
        reply.put("t", (long) Math.max(1, livePeers.size()));
        reply.put("l", (long) Math.max(1, livePeers.size()));
        reply.put("e", (long) Math.max(1, livePeers.size()));
        reply.put("m", (long) messages.size());
        if (!messages.isEmpty()) {
            ChatMessage any = messages.values().iterator().next();
            if (any.signature() != null) reply.put("s", any.signature());
            if (any.publicKey49() != null) reply.put("p", any.publicKey49());
        }
        return encryptEnvelope(keys.generalSecret(), Bencode.encode(reply));
    }

    // ---- Client RPCs ----

    public SyncReply syncWithPeer(InetSocketAddress peer, long timeoutMs) throws IOException {
        return syncWithPeer(node, peer, timeoutMs);
    }

    public SyncReply syncWithPeer(AzDhtNode node, InetSocketAddress peer, long timeoutMs) throws IOException {
        byte[] reqId = new byte[6];
        byte[] salt = new byte[8];
        RNG.nextBytes(reqId);
        RNG.nextBytes(salt);

        // Include already displayed backfill even after it leaves the transfer cache.
        var historySnapshot = getHistory(false);
        BloomFilterAddOnly bf = new BloomFilterAddOnly(Math.max(65, historySnapshot.size() * 12 + 65));
        for (ChatMessage m : historySnapshot) {
            if (m.signature() != null) bf.add(m.bloomKey(salt));
        }

        Map<String, Object> req = new LinkedHashMap<>();
        req.put("v", (long) VERSION);
        req.put("t", (long) RT_SYNC_REQUEST);
        req.put("u", nodeUid.clone());
        req.put("q", reqId);
        req.put("b", bf.toBencodeMap());
        req.put("r", salt);
        req.put("m", (long) historySnapshot.size());
        req.put("p", 0L);

        byte[] encryptedReq = encryptEnvelope(keys.generalSecret(), Bencode.encode(req));
        byte[] callKey = new byte[20];
        RNG.nextBytes(callKey);
        byte[] encryptedReply = node.dataCall(peer, keys.dhtListenKey(), callKey, encryptedReq, timeoutMs);
        byte[] plainReply = decryptEnvelope(keys.generalSecret(), encryptedReply);
        Map<String, Object> reply = Bencode.asDict(Bencode.decode(plainReply));
        if (reply == null) {
            throw new IOException("Invalid RT_SYNC_REPLY");
        }
        int status = Bencode.asInt(reply.get("s"), 0);
        boolean more = Bencode.asInt(reply.get("x"), 0) != 0;
        Map<String, Object> suggested = Bencode.asDict(reply.get("n"));

        List<Object> rawMsgs = Bencode.asList(reply.get("m"));
        byte[] gz = Bencode.asBytes(reply.get("z"));
        if (gz != null && gz.length > 0) {
            Map<String, Object> zMap = Bencode.asDict(Bencode.decode(gunzip(gz)));
            if (zMap != null) {
                rawMsgs = Bencode.asList(zMap.get("m"));
            }
        }

        List<ChatMessage> received = new ArrayList<>();
        if (rawMsgs != null) {
            // A sync batch can omit repeated public keys for the same author.
            Map<String, byte[]> authors = new HashMap<>();
            for (ChatMessage known : historySnapshot) {
                if (known.publicKey49() != null) authors.put(AzDhtCodec.bytesToHex(known.nodeUid()), known.publicKey49());
            }
            for (Object item : rawMsgs) {
                Map<String, Object> md = Bencode.asDict(item);
                if (md == null) continue;
                ChatMessage cm = fromMessageDict(md);
                if (cm.nodeUid() == null || cm.messageId() == null || cm.contentBytes() == null) continue;
                String uid = AzDhtCodec.bytesToHex(cm.nodeUid());
                if (cm.publicKey49() == null && authors.containsKey(uid)) {
                    cm = new ChatMessage(cm.nodeUid(), cm.messageId(), cm.contentBytes(), cm.signature(),
                            cm.ageSeconds(), cm.history(), authors.get(uid), cm.contactMap(), cm.controlDict());
                }
                if (verifyMessageSignature(cm)) {
                    authors.put(uid, cm.publicKey49());
                    addLocalMessage(cm);
                    received.add(cm);
                }
            }
        }
        return new SyncReply(status, received, more, suggested);
    }

    public PeekReply peekPeer(InetSocketAddress peer, long timeoutMs) throws IOException {
        byte[] encryptedReply = node.dataRead(peer, keys.peekXferKey(), keys.peekXferKey(), timeoutMs);
        byte[] plainReply = decryptEnvelope(keys.generalSecret(), encryptedReply);
        Map<String, Object> r = Bencode.asDict(Bencode.decode(plainReply));
        if (r == null) throw new IOException("Invalid Peek reply");
        return new PeekReply(
            Bencode.asInt(r.get("t"), 0),
            Bencode.asInt(r.get("l"), 0),
            Bencode.asInt(r.get("e"), 0),
            Bencode.asInt(r.get("m"), 0),
            Bencode.asBytes(r.get("s")),
            Bencode.asBytes(r.get("p"))
        );
    }
}
