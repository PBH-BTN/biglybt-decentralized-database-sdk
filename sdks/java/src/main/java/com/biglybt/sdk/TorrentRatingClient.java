package com.biglybt.sdk;

import com.biglybt.sdk.AzDhtCodec.TransportValue;

import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * BiglyBT decentralized torrent ratings client ({@code azrating} v1.9).
 * Key: {@code infohash(20B) || ".rating"} (27 bytes).
 * Value: canonical Bencode {@code {"c": comment, "n": nick, "s": score}} (&lt;= 509 bytes).
 * Write flag: {@code FLAG_ANON = 0x0010}.
 */
public final class TorrentRatingClient {

    public static final int MAX_SCORE = 5;
    public static final int MAX_VALUE_BYTES = 509;
    public static final int FLAG_ANON = AzDhtCodec.FLAG_ANON; // 0x0010
    private static final byte[] RATING_SUFFIX = ".rating".getBytes(StandardCharsets.US_ASCII);

    public record RatingEntry(int score, String nickname, String comment) {
        public String displayNickname() {
            return (nickname == null || nickname.isEmpty()) ? "Anonymous" : nickname;
        }
    }

    public record AggregatedRating(int count, double mean, double truncatedMean, List<RatingEntry> entries) {}

    private final DdbClient ddb;

    public TorrentRatingClient(DdbClient ddb) {
        this.ddb = ddb;
    }

    public static byte[] buildRawKey(byte[] infohash20) {
        if (infohash20 == null || infohash20.length != 20) {
            throw new IllegalArgumentException("infohash must be 20 bytes");
        }
        byte[] raw = new byte[27];
        System.arraycopy(infohash20, 0, raw, 0, 20);
        System.arraycopy(RATING_SUFFIX, 0, raw, 20, 7);
        return raw;
    }

    public static byte[] encodeRating(int score, String nickname, String comment) {
        if (score < 1 || score > MAX_SCORE) {
            throw new IllegalArgumentException("Score must be in 1.." + MAX_SCORE + ", got " + score);
        }
        String c = comment == null ? "" : comment;
        String n = c.isEmpty() ? "" : (nickname == null ? "" : nickname);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("c", c);
        m.put("n", n);
        m.put("s", (long) score);
        byte[] encoded = Bencode.encode(m);
        if (encoded.length > MAX_VALUE_BYTES) {
            throw new IllegalArgumentException("Encoded rating length " + encoded.length + " exceeds " + MAX_VALUE_BYTES);
        }
        return encoded;
    }

    public static RatingEntry decodeRating(byte[] payload) {
        Map<String, Object> m = Bencode.asDict(Bencode.decode(payload));
        if (m == null) return null;
        int score = Bencode.asInt(m.get("s"), 0);
        String nick = Bencode.asString(m.get("n"));
        String comment = Bencode.asString(m.get("c"));
        return new RatingEntry(score, nick == null ? "" : nick, comment == null ? "" : comment);
    }

    public int putRating(byte[] infohash20, int score, String nickname, String comment, long timeoutMs) {
        byte[] rawKey = buildRawKey(infohash20);
        byte[] value = encodeRating(score, nickname, comment);
        return ddb.put(rawKey, value, FLAG_ANON, timeoutMs);
    }

    public AggregatedRating getRatings(byte[] infohash20, int maxValues, long timeoutMs) {
        byte[] rawKey = buildRawKey(infohash20);
        List<TransportValue> vals = ddb.get(rawKey, AzDhtCodec.FLAG_SINGLE_VALUE, maxValues, timeoutMs);
        List<RatingEntry> entries = new ArrayList<>();
        for (TransportValue tv : vals) {
            try {
                RatingEntry e = decodeRating(tv.value());
                if (e != null && e.score() > 0 && e.score() <= MAX_SCORE) {
                    entries.add(e);
                }
            } catch (Exception ignored) {
                // skip malformed entry
            }
        }
        return aggregate(entries);
    }

    public static AggregatedRating aggregate(List<RatingEntry> entries) {
        List<RatingEntry> valid = new ArrayList<>();
        double sum = 0.0;
        for (RatingEntry e : entries) {
            if (e.score() > 0 && e.score() <= MAX_SCORE) {
                valid.add(e);
                sum += e.score();
            }
        }
        if (valid.isEmpty()) {
            return new AggregatedRating(0, 0.0, 0.0, valid);
        }
        double mean = sum / valid.size();
        // Truncate (do not round) to 1 decimal place per BEP
        double truncated = Math.floor(mean * 10.0) / 10.0;
        return new AggregatedRating(valid.size(), mean, truncated, valid);
    }
}
