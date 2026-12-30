package com.biglybt.sdk;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * High-level Decentralized Distributed Database (DDB) client over {@link AzDhtNode}.
 * Automatically SHA-1 hashes application keys (matching {@code DHTControlImpl.encodeKey}).
 */
public final class DdbClient {

    public static final int FLAG_SINGLE_VALUE = AzDhtCodec.FLAG_SINGLE_VALUE; // 0x0000
    public static final int FLAG_MULTI_VALUE = AzDhtCodec.FLAG_MULTI_VALUE;   // 0x0004
    public static final int FLAG_ANON = AzDhtCodec.FLAG_ANON;                 // 0x0010

    private final AzDhtNode node;

    public DdbClient(AzDhtNode node) {
        this.node = node;
    }

    public AzDhtNode getNode() {
        return node;
    }

    public static byte[] encodeKey(byte[] rawKey) {
        return AzDhtCodec.sha1(rawKey);
    }

    public static byte[] encodeKey(String key) {
        return AzDhtCodec.sha1(key.getBytes(StandardCharsets.UTF_8));
    }

    public int put(String key, byte[] value, int flags) {
        return put(key.getBytes(StandardCharsets.UTF_8), value, flags);
    }

    public int put(byte[] rawKey, byte[] value, int flags) {
        return put(rawKey, value, flags, AzDhtNode.DEFAULT_TIMEOUT_MS);
    }

    public int put(byte[] rawKey, byte[] value, int flags, long timeoutMs) {
        return node.put(encodeKey(rawKey), value, flags, timeoutMs);
    }

    public int putRaw(byte[] keyHash20, byte[] value, int flags, long timeoutMs) {
        return node.put(keyHash20, value, flags, timeoutMs);
    }

    public List<AzDhtCodec.TransportValue> get(String key, int flags, int maxValues, long timeoutMs) {
        return get(key.getBytes(StandardCharsets.UTF_8), flags, maxValues, timeoutMs);
    }

    public List<AzDhtCodec.TransportValue> get(byte[] rawKey, int flags, int maxValues, long timeoutMs) {
        return node.get(encodeKey(rawKey), flags, maxValues, timeoutMs);
    }

    public List<AzDhtCodec.TransportValue> getRaw(byte[] keyHash20, int flags, int maxValues, long timeoutMs) {
        return node.get(keyHash20, flags, maxValues, timeoutMs);
    }
}
