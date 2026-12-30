package com.biglybt.sdk;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * BiglyBT {@code BloomFilterAddOnly} wire-compatible implementation.
 * Uses exact signed 32-bit two's-complement wraparound arithmetic and LSB-first bit packing.
 */
public final class BloomFilterAddOnly {

    private final int maxBits;
    private final byte[] map;
    private int count;

    public BloomFilterAddOnly(int maxBits) {
        if (maxBits < 65) {
            maxBits = 65;
        }
        if ((maxBits & 1) == 0) {
            maxBits++;
        }
        this.maxBits = maxBits;
        this.map = new byte[(maxBits + 7) / 8];
        this.count = 0;
    }

    private BloomFilterAddOnly(int maxBits, byte[] map, int count) {
        this.maxBits = maxBits;
        this.map = map;
        this.count = count;
    }

    public int getMaxBits() {
        return maxBits;
    }

    public int getCount() {
        return count;
    }

    public byte[] getMap() {
        return map.clone();
    }

    public static int hashBase(byte[] data) {
        int res = 0x51f7ac81;
        for (byte b : data) {
            res = res * 191 + (b & 0xFF);
        }
        return res;
    }

    public static int[] computeIndices(byte[] data, int maxBits) {
        int v = hashBase(data);
        int h0 = v;
        int h1 = v * v;
        int h2 = v * 2 + 51;
        int h3 = v * 3 + 145;
        int h4 = v * 5 + 216;
        return new int[]{
            Math.abs(h0 % maxBits),
            Math.abs(h1 % maxBits),
            Math.abs(h2 % maxBits),
            Math.abs(h3 % maxBits),
            Math.abs(h4 % maxBits)
        };
    }

    public void add(byte[] data) {
        int[] indices = computeIndices(data, maxBits);
        for (int idx : indices) {
            map[idx / 8] |= (byte) (1 << (idx % 8));
        }
        count++;
    }

    public boolean contains(byte[] data) {
        int[] indices = computeIndices(data, maxBits);
        for (int idx : indices) {
            if (((map[idx / 8] >> (idx % 8)) & 0x01) == 0) {
                return false;
            }
        }
        return true;
    }

    public Map<String, Object> toBencodeMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("_impl", ".BloomFilterAddOnly");
        m.put("_max", (long) maxBits);
        m.put("_count", (long) count);
        m.put("map", map.clone());
        return m;
    }

    public static BloomFilterAddOnly fromBencodeMap(Map<String, Object> m) {
        int max = Bencode.asInt(m.get("_max"), 65);
        if (max < 65) max = 65;
        int cnt = Bencode.asInt(m.get("_count"), 0);
        byte[] rawMap = Bencode.asBytes(m.get("map"));
        byte[] copy = new byte[(max + 7) / 8];
        if (rawMap != null) {
            System.arraycopy(rawMap, 0, copy, 0, Math.min(rawMap.length, copy.length));
        }
        return new BloomFilterAddOnly(max, copy, cnt);
    }
}
