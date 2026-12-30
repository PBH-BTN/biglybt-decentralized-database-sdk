package com.biglybt.sdk;

import com.biglybt.sdk.AzDhtCodec.TransportValue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;

/**
 * BiglyBT decentralized swarm tag exchange client (RCM association records).
 * Key: {@code "az:rcm:assoc:" + UPPER_HEX(infohash)} (53 bytes).
 * Write flag: {@code FLAG_ANON = 0x0010}, Read flag: {@code FLAG_SINGLE_VALUE = 0x0000}.
 */
public final class TorrentTagClient {

    public static final int MAX_TITLE_LENGTH = 80;
    public static final int MAX_TAG_LENGTH = 20;
    public static final int MAX_TAGS_TOTAL_LENGTH = 64;
    public static final int MAX_SWARM_TAGS = 16;

    public static final int NET_PUBLIC = 0x01;
    public static final int NET_I2P = 0x02;
    public static final int NET_TOR = 0x04;

    private static final SecureRandom RNG = new SecureRandom();

    public record AssocRecord(
        String title,
        int rand,
        byte[] targetHash20,
        String targetTracker,
        List<String> sourceTagsM,
        List<String> targetTagsG,
        int networkMask,
        int seeds,
        int leechers,
        long sizeBytes
    ) {
        public String dedupKey() {
            return title + " % " + rand;
        }
    }

    private final DdbClient ddb;

    public TorrentTagClient(DdbClient ddb) {
        this.ddb = ddb;
    }

    public static byte[] buildRawKey(byte[] infohash20) {
        if (infohash20 == null || infohash20.length != 20) {
            throw new IllegalArgumentException("infohash must be 20 bytes");
        }
        String keyStr = "az:rcm:assoc:" + AzDhtCodec.bytesToUpperHex(infohash20);
        return keyStr.getBytes(StandardCharsets.UTF_8);
    }

    public static String truncateTag(String tag) {
        String s = tag.toLowerCase(Locale.ROOT).trim();
        if (s.length() > MAX_TAG_LENGTH) {
            s = s.substring(0, MAX_TAG_LENGTH);
        }
        while (s.getBytes(StandardCharsets.UTF_8).length > MAX_TAG_LENGTH && !s.isEmpty()) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    /**
     * Encodes tag list into compact binary length-prefixed UTF-8 blob:
     * {@code (uint8(len) || utf8_bytes)*}, max total 64 bytes, max 20 bytes per tag.
     */
    public static byte[] encodeTags(List<String> tags, boolean shuffle) {
        if (tags == null || tags.isEmpty()) return new byte[0];
        List<String> list = new ArrayList<>(tags);
        if (shuffle) {
            Collections.shuffle(list, RNG);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(MAX_TAGS_TOTAL_LENGTH);
        int rem = MAX_TAGS_TOTAL_LENGTH;
        for (String raw : list) {
            if (raw == null || raw.isBlank()) continue;
            String t = truncateTag(raw);
            if (t.isEmpty()) continue;
            byte[] tb = t.getBytes(StandardCharsets.UTF_8);
            if (rem < tb.length + 1) break;
            out.write(tb.length & 0xFF);
            out.write(tb, 0, tb.length);
            rem -= (tb.length + 1);
        }
        return out.toByteArray();
    }

    public static List<String> decodeTags(byte[] blob) {
        List<String> out = new ArrayList<>();
        if (blob == null) return out;
        int pos = 0;
        while (pos < blob.length) {
            int len = blob[pos++] & 0xFF;
            if (len > MAX_TAG_LENGTH || pos + len > blob.length) {
                break;
            }
            out.add(new String(blob, pos, len, StandardCharsets.UTF_8));
            pos += len;
        }
        return out;
    }

    public static boolean isSyntheticInternalTag(String tag) {
        return tag != null && tag.startsWith("_") && tag.endsWith("_");
    }

    public static List<String> filterUserTags(List<String> tags) {
        List<String> out = new ArrayList<>();
        for (String t : tags) {
            if (!isSyntheticInternalTag(t) && !out.contains(t)) {
                out.add(t);
                if (out.size() >= MAX_SWARM_TAGS) break;
            }
        }
        return out;
    }

    public static byte[] encodeAssocRecord(String title, byte[] targetHash20, List<String> sourceTagsM,
                                             List<String> targetTagsG, int networkMask) {
        String safeTitle = title == null ? "" : title;
        if (safeTitle.length() > MAX_TITLE_LENGTH) {
            safeTitle = safeTitle.substring(0, MAX_TITLE_LENGTH);
        }
        int rand = Math.abs(RNG.nextInt()) % 1000;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("d", safeTitle);
        m.put("r", (long) rand);
        if (targetHash20 != null && targetHash20.length == 20) {
            m.put("h", targetHash20);
        }
        byte[] mBlob = encodeTags(sourceTagsM, true);
        if (mBlob.length > 0) {
            m.put("m", mBlob);
            m.put("b", (long) (rand % 100));
        }
        byte[] gBlob = encodeTags(targetTagsG, true);
        if (gBlob.length > 0) {
            m.put("g", gBlob);
        }
        if (networkMask != NET_PUBLIC) {
            m.put("o", (long) (networkMask & 0xFF));
        }
        return Bencode.encode(m);
    }

    public static AssocRecord decodeAssocRecord(byte[] payload) {
        Map<String, Object> map = Bencode.asDict(Bencode.decode(payload));
        if (map == null) return null;
        String title = Bencode.asString(map.get("d"));
        int rand = Bencode.asInt(map.get("r"), 0);
        byte[] h = Bencode.asBytes(map.get("h"));
        String t = Bencode.asString(map.get("t"));
        List<String> mTags = decodeTags(Bencode.asBytes(map.get("m")));
        List<String> gTags = decodeTags(Bencode.asBytes(map.get("g")));
        int netMask = map.containsKey("o") ? Bencode.asInt(map.get("o"), NET_PUBLIC) : NET_PUBLIC;
        int seeds = Bencode.asInt(map.get("z"), 0);
        int leechers = Bencode.asInt(map.get("l"), 0);
        long size = Bencode.asLong(map.get("s"), 0L);
        return new AssocRecord(title == null ? "" : title, rand, h, t, mTags, gTags, netMask, seeds, leechers, size);
    }

    public int putTags(byte[] infohash20, String title, List<String> tags, long timeoutMs) {
        byte[] rawKey = buildRawKey(infohash20);
        // Self-association record carrying source tags in "m"
        byte[] payload = encodeAssocRecord(title, infohash20, tags, null, NET_PUBLIC);
        return ddb.put(rawKey, payload, AzDhtCodec.FLAG_ANON, timeoutMs);
    }

    public List<String> getSwarmTags(byte[] infohash20, int maxValues, long timeoutMs) {
        byte[] rawKey = buildRawKey(infohash20);
        List<TransportValue> vals = ddb.get(rawKey, AzDhtCodec.FLAG_SINGLE_VALUE, maxValues, timeoutMs);
        List<String> allTags = new ArrayList<>();
        Set<String> seenRecords = new HashSet<>();
        for (TransportValue tv : vals) {
            try {
                AssocRecord rec = decodeAssocRecord(tv.value());
                if (rec == null || !seenRecords.add(rec.dedupKey())) continue;
                allTags.addAll(rec.sourceTagsM());
                allTags.addAll(rec.targetTagsG());
            } catch (Exception ignored) {
                // skip malformed
            }
        }
        return filterUserTags(allTags);
    }
}
