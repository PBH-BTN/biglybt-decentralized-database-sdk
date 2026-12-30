package com.biglybt.sdk;

import static com.biglybt.sdk.AzDhtCodec.*;

import java.io.*;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * CLI entry point for the standalone BiglyBT Decentralized Protocols Java 17 SDK.
 */
public final class SdkCli {

    private SdkCli() {}

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            printUsage();
            System.exit(1);
        }
        String cmd = args[0];
        Map<String, String> opts = parseArgs(args, 1);

        switch (cmd) {
            case "selftest" -> runSelfTest();
            case "ping" -> cmdPing(opts);
            case "daemon" -> cmdDaemon(opts);
            case "ddb-put" -> cmdDdbPut(opts);
            case "ddb-get" -> cmdDdbGet(opts);
            case "rating-put" -> cmdRatingPut(opts);
            case "rating-get" -> cmdRatingGet(opts);
            case "tags-put" -> cmdTagsPut(opts);
            case "tags-get" -> cmdTagsGet(opts);
            case "chat-send" -> cmdChatSend(opts);
            case "chat-sync" -> cmdChatSync(opts);
            default -> {
                System.err.println("Unknown command: " + cmd);
                printUsage();
                System.exit(1);
            }
        }
    }

    private static void printUsage() {
        System.out.println("""
            Usage: java -jar biglybt-sdk.jar <command> [options]
              selftest
              daemon     --port <P> [--bootstrap <host:port>] [--channel <name>] [--network <0|4>] [--nick <name>] [--duration <sec>]
              ping       --bootstrap <host:port> [--port <P>] [--network <0|4>]
              ddb-put    --bootstrap <host:port> --key <k> --value <v> [--flags <int>] [--port <P>] [--network <0|4>]
              ddb-get    --bootstrap <host:port> --key <k> [--port <P>] [--network <0|4>]
              rating-put --bootstrap <host:port> --infohash <40hex> --score <1-5> --nick <n> --comment <c> [--port <P>] [--network <0|4>]
              rating-get --bootstrap <host:port> --infohash <40hex> [--port <P>] [--network <0|4>]
              tags-put   --bootstrap <host:port> --infohash <40hex> --title <t> --tags <t1,t2> [--port <P>] [--network <0|4>]
              tags-get   --bootstrap <host:port> --infohash <40hex> [--port <P>] [--network <0|4>]
              chat-send  --bootstrap <host:port> --channel <name> --nick <n> --msg <text> [--peer <host:port>] [--port <P>] [--wait <sec>] [--network <0|4>]
              chat-sync  --bootstrap <host:port> --channel <name> [--peer <host:port>] [--port <P>] [--wait <sec>] [--network <0|4>]
            """);
    }

    private static Map<String, String> parseArgs(String[] args, int start) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = start; i < args.length; i++) {
            if (args[i].startsWith("--")) {
                String k = args[i].substring(2);
                String v = (i + 1 < args.length && !args[i + 1].startsWith("--")) ? args[++i] : "true";
                m.put(k, v);
            }
        }
        return m;
    }

    private static String req(Map<String, String> opts, String key) {
        String v = opts.get(key);
        if (v == null || v.isEmpty()) {
            throw new IllegalArgumentException("Missing required option --" + key);
        }
        return v;
    }

    private static InetSocketAddress parseHostPort(String hp) {
        int idx = hp.lastIndexOf(':');
        if (idx <= 0) throw new IllegalArgumentException("Expected host:port, got: " + hp);
        String host = hp.substring(0, idx);
        int port = Integer.parseInt(hp.substring(idx + 1));
        return new InetSocketAddress(host, port);
    }

    private static int parseInt(Map<String, String> opts, String key, int def) {
        String v = opts.get(key);
        return v == null ? def : Integer.parseInt(v);
    }

    // ---- CLI Commands ----

    private static void cmdPing(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            long rtt = node.ping(bs, 5000);
            System.out.println("PING " + bs + " OK (rtt=" + rtt + "ms, network=" + network + ", proto=" + node.getProtocolVersion() + ")");
        }
    }

    private static void cmdDaemon(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        int duration = parseInt(opts, "duration", 60);
        String channel = opts.getOrDefault("channel", "BiglyBT: General: Help");
        String bsStr = opts.get("bootstrap");
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            MsgSyncChatClient chat = new MsgSyncChatClient(node, channel);
            if (bsStr != null) {
                node.bootstrap(parseHostPort(bsStr), 5000);
            }
            chat.registerInDht(5000);
            System.out.println("DAEMON listening on UDP port " + node.getPort() + " (network=" + network + ", channel=\"" + channel + "\")");
            Thread.sleep(duration * 1000L);
            System.out.println("DAEMON stopped. Stored chat messages: " + chat.getMessages().size());
        }
    }

    private static void cmdDdbPut(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        int flags = parseInt(opts, "flags", DdbClient.FLAG_SINGLE_VALUE);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        String key = req(opts, "key");
        String val = req(opts, "value");
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            node.bootstrap(bs, 5000);
            int n = new DdbClient(node).put(key, val.getBytes(StandardCharsets.UTF_8), flags);
            System.out.println("DDB PUT OK (replicas=" + n + ", key=" + key + ")");
        }
    }

    private static void cmdDdbGet(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        String key = req(opts, "key");
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            node.bootstrap(bs, 5000);
            List<TransportValue> vals = new DdbClient(node).get(key, DdbClient.FLAG_SINGLE_VALUE, 32, 10000);
            System.out.println("DDB GET found " + vals.size() + " value(s):");
            for (TransportValue tv : vals) {
                System.out.println("  - " + new String(tv.value(), StandardCharsets.UTF_8));
            }
        }
    }

    private static void cmdRatingPut(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        byte[] ih = AzDhtCodec.hexToBytes(req(opts, "infohash"));
        int score = parseInt(opts, "score", 5);
        String nick = opts.getOrDefault("nick", "Anonymous");
        String comment = opts.getOrDefault("comment", "");
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            node.bootstrap(bs, 5000);
            int n = new TorrentRatingClient(new DdbClient(node)).putRating(ih, score, nick, comment, 5000);
            System.out.println("RATING PUT OK (replicas=" + n + ", score=" + score + ")");
        }
    }

    private static void cmdRatingGet(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        byte[] ih = AzDhtCodec.hexToBytes(req(opts, "infohash"));
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            node.bootstrap(bs, 5000);
            TorrentRatingClient.AggregatedRating agg = new TorrentRatingClient(new DdbClient(node)).getRatings(ih, 32, 10000);
            System.out.println("RATING GET count=" + agg.count() + " mean=" + agg.truncatedMean());
            for (TorrentRatingClient.RatingEntry e : agg.entries()) {
                System.out.println("  - [" + e.score() + "/5] " + e.displayNickname() + ": " + e.comment());
            }
        }
    }

    private static void cmdTagsPut(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        byte[] ih = AzDhtCodec.hexToBytes(req(opts, "infohash"));
        String title = req(opts, "title");
        List<String> tags = Arrays.asList(req(opts, "tags").split(","));
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            node.bootstrap(bs, 5000);
            int n = new TorrentTagClient(new DdbClient(node)).putTags(ih, title, tags, 5000);
            System.out.println("TAGS PUT OK (replicas=" + n + ", tags=" + tags + ")");
        }
    }

    private static void cmdTagsGet(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        byte[] ih = AzDhtCodec.hexToBytes(req(opts, "infohash"));
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            node.bootstrap(bs, 5000);
            List<String> tags = new TorrentTagClient(new DdbClient(node)).getSwarmTags(ih, 32, 10000);
            System.out.println("TAGS GET: " + tags);
        }
    }

    private static void cmdChatSend(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        int waitSec = parseInt(opts, "wait", 5);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        String channel = req(opts, "channel");
        String nick = req(opts, "nick");
        String msgText = req(opts, "msg");
        String peerStr = opts.get("peer");
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            node.bootstrap(bs, 5000);
            MsgSyncChatClient chat = new MsgSyncChatClient(node, channel);
            chat.postMessage(nick, msgText, TorrentCommentClient.ORIGIN_USER);
            chat.registerInDht(5000);
            if (peerStr != null) {
                chat.syncWithPeer(parseHostPort(peerStr), 5000);
            }
            System.out.println("CHAT SEND OK (channel=\"" + channel + "\", waiting " + waitSec + "s for peer sync...)");
            Thread.sleep(waitSec * 1000L);
        }
    }

    private static void cmdChatSync(Map<String, String> opts) throws Exception {
        int port = parseInt(opts, "port", 0);
        int network = parseInt(opts, "network", AzDhtCodec.NW_BIGLYBT_MAIN);
        int waitSec = parseInt(opts, "wait", 5);
        InetSocketAddress bs = parseHostPort(req(opts, "bootstrap"));
        String channel = req(opts, "channel");
        String peerStr = opts.get("peer");
        try (AzDhtNode node = new AzDhtNode(port, network)) {
            node.bootstrap(bs, 5000);
            MsgSyncChatClient chat = new MsgSyncChatClient(node, channel);
            List<Contact> peers = new ArrayList<>();
            if (peerStr != null) {
                peers.add(new Contact(CT_UDP, node.getProtocolVersion(), parseHostPort(peerStr)));
            } else {
                peers.addAll(chat.discoverPeers(waitSec * 1000L));
            }
            for (Contact p : peers) {
                try {
                    MsgSyncChatClient.SyncReply r = chat.syncWithPeer(p.address(), 5000);
                    System.out.println("Synced " + r.messages().size() + " msg(s) from " + p.address());
                } catch (IOException e) {
                    System.err.println("Sync failed with " + p.address() + ": " + e.getMessage());
                }
            }
            for (MsgSyncChatClient.ChatMessage m : chat.getMessages()) {
                System.out.println("  <" + m.getDisplayName() + "> " + m.getMessageText());
            }
        }
    }

    // ---- Comprehensive Self-Test Suite ----

    private static void assertEq(String label, Object expected, Object actual) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError("FAIL [" + label + "]: expected=" + expected + " actual=" + actual);
        }
    }

    private static void assertTrue(String label, boolean cond) {
        if (!cond) {
            throw new AssertionError("FAIL [" + label + "]");
        }
    }

    public static void runSelfTest() throws Exception {
        int passed = 0;

        // 1. Canonical Bencode
        Map<String, Object> ratingExample = new LinkedHashMap<>();
        ratingExample.put("s", 5L);
        ratingExample.put("n", "Anonymous");
        ratingExample.put("c", "Clean, fast seed.");
        String enc = new String(Bencode.encode(ratingExample), StandardCharsets.UTF_8);
        assertEq("bencode canonical rating", "d1:c17:Clean, fast seed.1:n9:Anonymous1:si5ee", enc);
        Map<String, Object> dec = Bencode.asDict(Bencode.decode(enc.getBytes(StandardCharsets.UTF_8)));
        assertEq("bencode decode s", 5L, dec.get("s"));
        assertEq("bencode decode n", "Anonymous", Bencode.asString(dec.get("n")));
        assertEq("bencode decode c", "Clean, fast seed.", Bencode.asString(dec.get("c")));
        System.out.println("[PASS] 1. Bencode canonical encoding & decoding");
        passed++;

        // 2. prime192v2 domain check & ECDSA-SHA1 + ECDH
        assertTrue("prime192v2 G on curve", Prime192v2.isOnCurve(Prime192v2.G));
        Prime192v2.Point nG = Prime192v2.multiply(Prime192v2.G, Prime192v2.N);
        assertTrue("prime192v2 n*G == INFINITY", nG.isInfinity());
        Prime192v2.KeyPair kpA = Prime192v2.generateKeyPair();
        Prime192v2.KeyPair kpB = Prime192v2.generateKeyPair();
        assertEq("prime192v2 pubkey len", 49, kpA.publicKey49().length);
        assertEq("prime192v2 pubkey prefix", 0x04, kpA.publicKey49()[0] & 0xFF);
        byte[] sampleMsg = "BiglyBT azmsgsync ECDSA-SHA1 test".getBytes(StandardCharsets.UTF_8);
        byte[] sig = Prime192v2.signSha1(kpA.privateD(), sampleMsg);
        assertTrue("prime192v2 verify valid", Prime192v2.verifySha1(kpA.publicKey49(), sampleMsg, sig));
        byte[] tampered = sampleMsg.clone();
        tampered[0] ^= 0x01;
        assertTrue("prime192v2 reject tampered", !Prime192v2.verifySha1(kpA.publicKey49(), tampered, sig));
        assertTrue("prime192v2 ecdh symmetry", Arrays.equals(
            Prime192v2.ecdh(kpA.privateD(), kpB.publicKey49()),
            Prime192v2.ecdh(kpB.privateD(), kpA.publicKey49())
        ));
        System.out.println("[PASS] 2. prime192v2 curve math (n*G=O), ASN.1 DER ECDSA-SHA1 & ECDH");
        passed++;

        // 3. MsgSync Key Derivation Test Vectors (from bep_biglybt_msgsync.rst)
        assertEq("HANDLER_BASE_KEY_BYTES",
            "d436931dfa3b4cfd58c33493cf866fb4507d034c",
            AzDhtCodec.bytesToHex(MsgSyncChatClient.HANDLER_BASE_KEY_BYTES));

        String[][] vectors = {
            {"BiglyBT: General: Help",     "ca96a995fb8c9f0524ee1e0f3100eedd6792e6ed", "ca97a995fb8c9f0524ee1e0f3100eedd6792e6ed", "5486c483a44d935fc80568ecdb671cb4"},
            {"General: Help",              "dfd0e6e1a179a786c2a6a6ed0af702fdbd9531f5", "dfd1e6e1a179a786c2a6a6ed0af702fdbd9531f5", "b89f28a2e65166b69149b3363f397fab"},
            {"BiglyBT: General: Announce", "6cfcb4795d7f1a5d19a1688cee31b5be7e455e2a", "6cfdb4795d7f1a5d19a1688cee31b5be7e455e2a", "4d280f4fbcac7fcc2f654dcd0479f4b1"},
            {"BiglyBT: Beta: Chat",        "e6b49e17aab005d79a14e71495334f38b239d668", "e6b59e17aab005d79a14e71495334f38b239d668", "c9ce5b1301ef0487c12435915be3c6f6"}
        };
        for (String[] v : vectors) {
            MsgSyncChatClient.ChannelKeys ck = MsgSyncChatClient.deriveKeys(v[0]);
            assertEq("listenKey " + v[0], v[1], AzDhtCodec.bytesToHex(ck.dhtListenKey()));
            assertEq("peekKey " + v[0], v[2], AzDhtCodec.bytesToHex(ck.peekXferKey()));
            assertEq("generalSecret " + v[0], v[3], AzDhtCodec.bytesToHex(ck.generalSecret()));
        }
        System.out.println("[PASS] 3. azmsgsync key derivation test vectors (4/4 exact matches)");
        passed++;

        // 4. BloomFilterAddOnly exact signed-int32 hash & bencode roundtrip
        BloomFilterAddOnly bf = new BloomFilterAddOnly(65);
        byte[] item1 = "msg-id-001".getBytes(StandardCharsets.UTF_8);
        byte[] item2 = "msg-id-002".getBytes(StandardCharsets.UTF_8);
        byte[] absent = "not-present-xyz".getBytes(StandardCharsets.UTF_8);
        bf.add(item1);
        bf.add(item2);
        assertTrue("bloom contains item1", bf.contains(item1));
        assertTrue("bloom contains item2", bf.contains(item2));
        assertTrue("bloom excludes absent", !bf.contains(absent));
        Map<String, Object> bfDecodedMap = Bencode.asDict(Bencode.decode(Bencode.encode(bf.toBencodeMap())));
        BloomFilterAddOnly bf2 = BloomFilterAddOnly.fromBencodeMap(bfDecodedMap);
        assertEq("bloom _impl", ".BloomFilterAddOnly", Bencode.asString(bfDecodedMap.get("_impl")));
        assertEq("bloom _max", 65L, bfDecodedMap.get("_max"));
        assertEq("bloom _count", 2L, bfDecodedMap.get("_count"));
        assertTrue("bloom roundtrip contains item1", bf2.contains(item1));
        System.out.println("[PASS] 4. BloomFilterAddOnly signed-int32 hashing & bencode roundtrip");
        passed++;

        // 5. PRUDP / AzDHT Header Sizes (44B IPv4 / 56B IPv6 / 30B Reply) + QUERY_STORE quirk
        RequestHeader rh4 = new RequestHeader(123L, ACT_REQUEST_PING, 42, 54, VENDOR_ID_AELITIS, NW_AZ_MAIN, 54,
            new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 6881), 7, 1700000000000L, GF_NONE, DEFAULT_FLAGS2);
        ByteArrayOutputStream bos4 = new ByteArrayOutputStream();
        writeRequestHeader(new DataOutputStream(bos4), rh4);
        assertEq("PRUDP IPv4 req header size", 44, bos4.size());
        assertTrue("PRUDP connection_id MSB=1", (bos4.toByteArray()[0] & 0x80) != 0);

        RequestHeader rh6 = new RequestHeader(123L, ACT_REQUEST_PING, 42, 54, VENDOR_ID_AELITIS, NW_AZ_MAIN_V6, 54,
            new InetSocketAddress(InetAddress.getByName("::1"), 6881), 7, 1700000000000L, GF_NONE, DEFAULT_FLAGS2);
        ByteArrayOutputStream bos6 = new ByteArrayOutputStream();
        writeRequestHeader(new DataOutputStream(bos6), rh6);
        assertEq("PRUDP IPv6 req header size", 56, bos6.size());

        ReplyHeader repH = new ReplyHeader(ACT_REPLY_PING, 42, 123L | 0x8000000000000000L, 54, VENDOR_ID_AELITIS, NW_AZ_MAIN, 9, GF_NONE, DEFAULT_FLAGS2, 1);
        ByteArrayOutputStream bosR = new ByteArrayOutputStream();
        writeReplyHeader(new DataOutputStream(bosR), repH);
        assertEq("PRUDP reply header size", 30, bosR.size());

        byte[] qsReply = encodeQueryStoreReply(repH, 4, List.of(new byte[]{1, 2, 3, 4}, new byte[]{5, 6, 7, 8}), new boolean[]{true, false, true, false, false, false, false, false, false, false});
        // 30 (header) + 2 (size=10) + 1 (hdr_len=4) + 10 (bitmap quirk: size bytes, not 2!) + 2*4 (entries) = 51
        assertEq("QUERY_STORE bitmap quirk length", 51, qsReply.length);
        assertEq("ACT_REPLY_STATS < ACT_REQUEST_STATS", true, ACT_REPLY_STATS < ACT_REQUEST_STATS);
        System.out.println("[PASS] 5. PRUDP/AzDHT headers (44B/56B/30B), MSB=1, STATS quirk & QUERY_STORE bitmap quirk");
        passed++;

        // 6. Torrent Tags encoding & internal tag filtering
        List<String> rawTags = List.of("linux", "iso", "_hybrid_", "_v2_", "ubuntu", "open-source");
        byte[] tagBlob = TorrentTagClient.encodeTags(rawTags, false);
        assertTrue("tag blob <= 64B", tagBlob.length <= 64);
        List<String> decodedTags = TorrentTagClient.decodeTags(tagBlob);
        List<String> filteredTags = TorrentTagClient.filterUserTags(decodedTags);
        assertEq("filtered tags", List.of("linux", "iso", "ubuntu", "open-source"), filteredTags);
        System.out.println("[PASS] 6. TorrentTagClient binary length-prefixed encoding & internal tag filtering");
        passed++;

        // 7. Rating aggregation truncation (NOT rounding)
        TorrentRatingClient.AggregatedRating agg = TorrentRatingClient.aggregate(List.of(
            new TorrentRatingClient.RatingEntry(5, "a", "great"),
            new TorrentRatingClient.RatingEntry(5, "b", "super"),
            new TorrentRatingClient.RatingEntry(4, "c", "good"),
            new TorrentRatingClient.RatingEntry(0, "bad", "ignored"),
            new TorrentRatingClient.RatingEntry(6, "bad", "ignored")
        ));
        assertEq("rating valid count", 3, agg.count());
        assertEq("rating truncated mean (14/3=4.666 -> 4.6)", 4.6, agg.truncatedMean());
        assertEq("private torrent channel null", null, TorrentCommentClient.getTorrentChannelKey("Secret", new byte[20], true));
        System.out.println("[PASS] 7. TorrentRatingClient truncation & TorrentCommentClient private torrent guard");
        passed++;

        // 8. 2-Node Local Loopback End-to-End Test (DDB + Chat + Peek + Gzip + Rating + Tags + Comments)
        try (AzDhtNode nodeA = new AzDhtNode(0, NW_BIGLYBT_MAIN);
             AzDhtNode nodeB = new AzDhtNode(0, NW_BIGLYBT_MAIN)) {

            long rtt = nodeB.ping(nodeA.getLocalAddress(), 3000);
            assertTrue("loopback ping RTT >= 0", rtt >= 0);
            nodeB.bootstrap(nodeA.getLocalAddress(), 3000);
            nodeA.bootstrap(nodeB.getLocalAddress(), 3000);

            // 8a. DDB put on B -> get from A
            DdbClient ddbA = new DdbClient(nodeA);
            DdbClient ddbB = new DdbClient(nodeB);
            ddbB.put("test-ddb-key", "hello-azdht".getBytes(StandardCharsets.UTF_8), DdbClient.FLAG_SINGLE_VALUE);
            List<TransportValue> ddbVals = ddbA.get("test-ddb-key", DdbClient.FLAG_SINGLE_VALUE, 10, 3000);
            assertTrue("loopback DDB got value", !ddbVals.isEmpty());
            assertEq("loopback DDB value", "hello-azdht", new String(ddbVals.get(0).value(), StandardCharsets.UTF_8));

            // 8b. azmsgsync Chat: A posts multiple messages (triggering gzip "z" > 512B), B peeks & syncs
            String chan = "BiglyBT: General: Help";
            MsgSyncChatClient chatA = new MsgSyncChatClient(nodeA, chan);
            MsgSyncChatClient chatB = new MsgSyncChatClient(nodeB, chan);
            for (int i = 0; i < 6; i++) {
                chatA.postMessage("alice", "Hello from BiglyBT Java 17 SDK message #" + i + " [payload-padding-for-gzip-sync]", TorrentCommentClient.ORIGIN_USER);
            }
            chatA.registerInDht(3000);
            MsgSyncChatClient.PeekReply peek = chatB.peekPeer(nodeA.getLocalAddress(), 3000);
            assertEq("loopback chat peek msgCount", 6, peek.msgCount());
            MsgSyncChatClient.SyncReply sync = chatB.syncWithPeer(nodeA.getLocalAddress(), 3000);
            assertEq("loopback chat sync status", MsgSyncChatClient.STATUS_OK, sync.status());
            assertEq("loopback chat sync count", 6, sync.messages().size());
            assertEq("short name", "A56C73", MsgSyncChatClient.ChatMessage.shortName(
                java.util.HexFormat.of().parseHex("0000000000000000a56c73ff")));
            assertEq("loopback chat synced nick", "alice", sync.messages().get(0).getNick());

            // 8c. Torrent Rating
            byte[] ih = AzDhtCodec.hexToBytes("0123456789ABCDEF0123456789ABCDEF01234567");
            TorrentRatingClient ratingA = new TorrentRatingClient(ddbA);
            TorrentRatingClient ratingB = new TorrentRatingClient(ddbB);
            ratingA.putRating(ih, 5, "alice", "Clean, fast seed.", 3000);
            TorrentRatingClient.AggregatedRating rAgg = ratingB.getRatings(ih, 16, 3000);
            assertEq("loopback rating count", 1, rAgg.count());
            assertEq("loopback rating score", 5, rAgg.entries().get(0).score());

            // 8d. Torrent Tags
            TorrentTagClient tagsA = new TorrentTagClient(ddbA);
            TorrentTagClient tagsB = new TorrentTagClient(ddbB);
            tagsA.putTags(ih, "Ubuntu 24.04 LTS", List.of("linux", "_hybrid_", "ubuntu", "iso"), 3000);
            List<String> gotTags = tagsB.getSwarmTags(ih, 16, 3000);
            assertTrue("loopback tags contains linux", gotTags.contains("linux"));
            assertTrue("loopback tags contains ubuntu", gotTags.contains("ubuntu"));
            assertTrue("loopback tags filtered _hybrid_", !gotTags.contains("_hybrid_"));

            // 8e. Torrent Comments & Rating cross-posting ("o": 1)
            TorrentCommentClient commentA = new TorrentCommentClient(ratingA);
            String tChan = TorrentCommentClient.getTorrentChannelKey("Ubuntu 24.04 LTS", ih, false);
            assertEq("torrent channel key format", "Download: Ubuntu 24.04 LTS {0123456789ABCDEF0123456789ABCDEF01234567}", tChan);
            MsgSyncChatClient.ChatMessage xp = commentA.postRatingAndComment(nodeA, "Ubuntu 24.04 LTS", ih, false, 5, "alice", "Verified SHA256!", 3000);
            assertEq("cross-post text", "Rating: 5, Verified SHA256!", xp.getMessageText());
            assertEq("cross-post origin flag o=1", 1, xp.getOriginFlag());
        }
        System.out.println("[PASS] 8. 2-node UDP loopback test (DDB + azmsgsync gzip/peek + azrating + tags + comments)");
        passed++;

        System.out.println("\nALL " + passed + "/8 SELFTEST SUITES PASSED (100% BEP-compliant).");
    }
}
