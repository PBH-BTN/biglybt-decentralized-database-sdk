package com.biglybt.sdk;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Canonical Bencode encoder and decoder.
 * Dictionaries are always encoded with keys sorted lexicographically by raw UTF-8 unsigned bytes.
 * Decoded byte strings are returned as {@code byte[]}, integers as {@code Long},
 * lists as {@code List<Object>}, and dictionaries as {@code Map<String, Object>}.
 */
public final class Bencode {

    private Bencode() {}

    public static byte[] encode(Object value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(128);
        encodeInto(value, out);
        return out.toByteArray();
    }

    @SuppressWarnings("unchecked")
    private static void encodeInto(Object value, ByteArrayOutputStream out) {
        if (value == null) {
            throw new IllegalArgumentException("Cannot bencode null value");
        }
        if (value instanceof byte[] bytes) {
            writeBytes(bytes, out);
        } else if (value instanceof String str) {
            writeBytes(str.getBytes(StandardCharsets.UTF_8), out);
        } else if (value instanceof Integer || value instanceof Long || value instanceof Short || value instanceof Byte) {
            long num = ((Number) value).longValue();
            out.write('i');
            byte[] digits = Long.toString(num).getBytes(StandardCharsets.US_ASCII);
            out.write(digits, 0, digits.length);
            out.write('e');
        } else if (value instanceof Boolean b) {
            out.write('i');
            out.write(b ? '1' : '0');
            out.write('e');
        } else if (value instanceof List<?> list) {
            out.write('l');
            for (Object item : list) {
                encodeInto(item, out);
            }
            out.write('e');
        } else if (value instanceof Map<?, ?> map) {
            List<Map.Entry<byte[], Object>> entries = new ArrayList<>(map.size());
            for (Map.Entry<?, ?> e : map.entrySet()) {
                Object k = e.getKey();
                byte[] keyBytes;
                if (k instanceof byte[] kb) {
                    keyBytes = kb;
                } else if (k instanceof String ks) {
                    keyBytes = ks.getBytes(StandardCharsets.UTF_8);
                } else {
                    throw new IllegalArgumentException("Unsupported bencode dict key type: " + k.getClass());
                }
                entries.add(new AbstractMap.SimpleImmutableEntry<>(keyBytes, e.getValue()));
            }
            entries.sort((a, b) -> Arrays.compareUnsigned(a.getKey(), b.getKey()));
            out.write('d');
            for (Map.Entry<byte[], Object> e : entries) {
                writeBytes(e.getKey(), out);
                encodeInto(e.getValue(), out);
            }
            out.write('e');
        } else {
            throw new IllegalArgumentException("Unsupported bencode type: " + value.getClass().getName());
        }
    }

    private static void writeBytes(byte[] bytes, ByteArrayOutputStream out) {
        byte[] lenBytes = Integer.toString(bytes.length).getBytes(StandardCharsets.US_ASCII);
        out.write(lenBytes, 0, lenBytes.length);
        out.write(':');
        out.write(bytes, 0, bytes.length);
    }

    public static Object decode(byte[] data) {
        if (data == null || data.length == 0) {
            throw new IllegalArgumentException("Empty bencode input");
        }
        int[] pos = {0};
        Object result = decodeAt(data, pos);
        if (pos[0] != data.length) {
            throw new IllegalArgumentException("Trailing bytes after bencode value at offset " + pos[0]);
        }
        return result;
    }

    public static Object decodePrefix(byte[] data, int offset, int[] nextOffset) {
        int[] pos = {offset};
        Object result = decodeAt(data, pos);
        if (nextOffset != null && nextOffset.length > 0) {
            nextOffset[0] = pos[0];
        }
        return result;
    }

    private static Object decodeAt(byte[] data, int[] pos) {
        if (pos[0] >= data.length) {
            throw new IllegalArgumentException("Unexpected end of bencode input at " + pos[0]);
        }
        int ch = data[pos[0]] & 0xFF;
        if (ch == 'i') {
            return decodeInt(data, pos);
        } else if (ch == 'l') {
            return decodeList(data, pos);
        } else if (ch == 'd') {
            return decodeDict(data, pos);
        } else if (ch >= '0' && ch <= '9') {
            return decodeBytes(data, pos);
        }
        throw new IllegalArgumentException("Invalid bencode token 0x" + Integer.toHexString(ch) + " at offset " + pos[0]);
    }

    private static Long decodeInt(byte[] data, int[] pos) {
        pos[0]++; // skip 'i'
        int start = pos[0];
        while (pos[0] < data.length && data[pos[0]] != 'e') {
            pos[0]++;
        }
        if (pos[0] >= data.length) {
            throw new IllegalArgumentException("Unterminated bencode integer at " + start);
        }
        String numStr = new String(data, start, pos[0] - start, StandardCharsets.US_ASCII);
        pos[0]++; // skip 'e'
        if (numStr.isEmpty()) {
            throw new IllegalArgumentException("Empty bencode integer");
        }
        return Long.parseLong(numStr);
    }

    private static byte[] decodeBytes(byte[] data, int[] pos) {
        int start = pos[0];
        while (pos[0] < data.length && data[pos[0]] != ':') {
            pos[0]++;
        }
        if (pos[0] >= data.length) {
            throw new IllegalArgumentException("Unterminated bencode byte-string length at " + start);
        }
        int len = Integer.parseInt(new String(data, start, pos[0] - start, StandardCharsets.US_ASCII));
        pos[0]++; // skip ':'
        if (len < 0 || pos[0] + len > data.length) {
            throw new IllegalArgumentException("Invalid bencode byte-string length " + len + " at " + pos[0]);
        }
        byte[] out = Arrays.copyOfRange(data, pos[0], pos[0] + len);
        pos[0] += len;
        return out;
    }

    private static List<Object> decodeList(byte[] data, int[] pos) {
        pos[0]++; // skip 'l'
        List<Object> list = new ArrayList<>();
        while (pos[0] < data.length && data[pos[0]] != 'e') {
            list.add(decodeAt(data, pos));
        }
        if (pos[0] >= data.length) {
            throw new IllegalArgumentException("Unterminated bencode list");
        }
        pos[0]++; // skip 'e'
        return list;
    }

    private static Map<String, Object> decodeDict(byte[] data, int[] pos) {
        pos[0]++; // skip 'd'
        Map<String, Object> dict = new LinkedHashMap<>();
        while (pos[0] < data.length && data[pos[0]] != 'e') {
            byte[] keyBytes = decodeBytes(data, pos);
            String key = new String(keyBytes, StandardCharsets.UTF_8);
            Object val = decodeAt(data, pos);
            dict.put(key, val);
        }
        if (pos[0] >= data.length) {
            throw new IllegalArgumentException("Unterminated bencode dict");
        }
        pos[0]++; // skip 'e'
        return dict;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> asDict(Object obj) {
        if (obj instanceof Map<?, ?> m) {
            return (Map<String, Object>) m;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> asList(Object obj) {
        if (obj instanceof List<?> l) {
            return (List<Object>) l;
        }
        return null;
    }

    public static byte[] asBytes(Object obj) {
        if (obj instanceof byte[] b) {
            return b;
        }
        if (obj instanceof String s) {
            return s.getBytes(StandardCharsets.UTF_8);
        }
        return null;
    }

    public static String asString(Object obj) {
        if (obj instanceof String s) {
            return s;
        }
        if (obj instanceof byte[] b) {
            return new String(b, StandardCharsets.UTF_8);
        }
        return null;
    }

    public static long asLong(Object obj, long defaultValue) {
        if (obj instanceof Number n) {
            return n.longValue();
        }
        return defaultValue;
    }

    public static int asInt(Object obj, int defaultValue) {
        if (obj instanceof Number n) {
            return n.intValue();
        }
        return defaultValue;
    }
}
