package com.biglybt.sdk;

import java.io.*;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/**
 * Complete byte-for-byte wire codec for BiglyBT DDB / AzDHT over PRUDP (v51..v55).
 */
public final class AzDhtCodec {

    // Transport limits
    public static final int MAX_PACKET_SIZE = 8192;
    public static final int PACKET_MAX_BYTES = 1400;
    public static final int DEFAULT_UDP_TIMEOUT_MS = 30000;
    public static final int MAX_VALUE_SIZE = 512;
    public static final int MAX_DATA_SIZE = 1317;
    public static final int MAX_KEYS_PER_PACKET = 255;
    public static final int MAX_VALUES_PER_KEY = 255;

    // Networks
    public static final int NW_MAIN = 0;
    public static final int NW_AZ_MAIN = 0;
    public static final int NW_AZ_CVS = 1;
    public static final int NW_AZ_MAIN_V6 = 3;
    public static final int NW_BIGLYBT_MAIN = 4;

    // Protocol versions
    public static final int PROTOCOL_VERSION_AZ_MAIN = 54;
    public static final int PROTOCOL_VERSION_AZ_CVS = 54;
    public static final int PROTOCOL_VERSION_BIGLYBT = 55;
    public static final int PROTOCOL_VERSION_MIN = 51;

    // Vendor IDs
    public static final int VENDOR_ID_AELITIS = 0x00;
    public static final int VENDOR_ID_SHARENET = 0x01;
    public static final int VENDOR_ID_NONE = 0xFF;

    // Action IDs (1024..1039)
    public static final int ACT_REQUEST_PING = 1024;
    public static final int ACT_REPLY_PING = 1025;
    public static final int ACT_REQUEST_STORE = 1026;
    public static final int ACT_REPLY_STORE = 1027;
    public static final int ACT_REQUEST_FIND_NODE = 1028;
    public static final int ACT_REPLY_FIND_NODE = 1029;
    public static final int ACT_REQUEST_FIND_VALUE = 1030;
    public static final int ACT_REPLY_FIND_VALUE = 1031;
    public static final int ACT_REPLY_ERROR = 1032;
    public static final int ACT_REPLY_STATS = 1033;   // NOTE: lower than ACT_REQUEST_STATS!
    public static final int ACT_REQUEST_STATS = 1034;
    public static final int ACT_DATA = 1035;          // Always uses Request header in BOTH directions
    public static final int ACT_REQUEST_KEY_BLOCK = 1036;
    public static final int ACT_REPLY_KEY_BLOCK = 1037;
    public static final int ACT_REQUEST_QUERY_STORE = 1038;
    public static final int ACT_REPLY_QUERY_STORE = 1039;

    // Header flags
    public static final int GF_NONE = 0x00;
    public static final int GF_DHT_SLEEPING = 0x01;
    public static final int DEFAULT_FLAGS2 = 0xFF;

    // Contact type
    public static final int CT_UDP = 1;

    // Diversification types
    public static final int DT_NONE = 1;
    public static final int DT_FREQUENCY = 2;
    public static final int DT_SIZE = 3;

    // DHT.FLAG_*
    public static final int FLAG_SINGLE_VALUE = 0x0000;
    public static final int FLAG_NONE = 0x0000;
    public static final int FLAG_DOWNLOADING = 0x0001;
    public static final int FLAG_SEEDING = 0x0002;
    public static final int FLAG_MULTI_VALUE = 0x0004;
    public static final int FLAG_STATS = 0x0008;
    public static final int FLAG_ANON = 0x0010;
    public static final int FLAG_PRECIOUS = 0x0020;
    public static final int FLAG_BRIDGED = 0x0040;

    // Node status
    public static final int NODE_STATUS_UNKNOWN = 0xFFFFFFFF;
    public static final int NODE_STATUS_ROUTABLE = 0x00000001;

    // Error types
    public static final int ET_UNKNOWN = 0;
    public static final int ET_ORIGINATOR_ADDRESS_WRONG = 1;
    public static final int ET_KEY_BLOCKED = 2;

    // Data transfer packet types
    public static final int PT_READ_REQUEST = 0x00;
    public static final int PT_READ_REPLY = 0x01;
    public static final int PT_WRITE_REQUEST = 0x02;
    public static final int PT_WRITE_REPLY = 0x03;

    // Stats types
    public static final int STATS_TYPE_ORIGINAL = 1;
    public static final int STATS_TYPE_NP_VER2 = 2;

    private AzDhtCodec() {}

    public static int defaultProtocolVersion(int network) {
        return network == NW_BIGLYBT_MAIN ? PROTOCOL_VERSION_BIGLYBT : PROTOCOL_VERSION_AZ_MAIN;
    }

    public static boolean isRequestAction(int action) {
        return action == ACT_REQUEST_PING
            || action == ACT_REQUEST_STORE
            || action == ACT_REQUEST_FIND_NODE
            || action == ACT_REQUEST_FIND_VALUE
            || action == ACT_REQUEST_STATS
            || action == ACT_DATA
            || action == ACT_REQUEST_KEY_BLOCK
            || action == ACT_REQUEST_QUERY_STORE;
    }

    // ---- Utility Crypto ----

    public static byte[] sha1(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-1").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }

    public static byte[] md5(byte[] data) {
        try {
            return MessageDigest.getInstance("MD5").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("MD5 unavailable", e);
        }
    }

    public static byte[] xor(byte[] a, byte[] b) {
        int len = Math.min(a.length, b.length);
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }

    public static String bytesToHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    public static String bytesToUpperHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(String.format("%02X", b & 0xFF));
        }
        return sb.toString();
    }

    public static byte[] hexToBytes(String hex) {
        String clean = hex.trim();
        if ((clean.length() & 1) != 0) {
            throw new IllegalArgumentException("Hex string must have even length: " + hex);
        }
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    // ---- Node ID & Anti-Spoof ----

    public static byte[] getNodeId(InetAddress ia, int port, int proto, String unresolvedHostname) {
        String key;
        if (ia == null && "dht6.biglybt.com".equalsIgnoreCase(unresolvedHostname)) {
            key = "IPv6SeedHack";
        } else {
            byte[] b = ia.getAddress();
            if (proto >= 50 && b.length == 4) {
                long K2 = 2500L, K3 = 50L, K4 = 5L;
                long result = port % K4;
                result = ((((long) (b[3] & 0xFF) << 8) | result) % K3);
                result = ((((long) (b[2] & 0xFF) << 16) | result) % K2);
                result = (((long) (b[1] & 0xFF) << 24) | result);
                result = (((long) (b[0] & 0xFF) << 32) | result);
                key = Long.toString(result);
            } else if ((proto >= 50 && b.length == 16) || proto >= 33) {
                key = ia.getHostAddress() + ":" + (port % 8);
            } else if (proto >= 32) {
                key = ia.getHostAddress() + ":" + (port % 1999);
            } else {
                key = ia.getHostAddress() + ":" + port;
            }
        }
        return sha1(key.getBytes(StandardCharsets.US_ASCII));
    }

    public static byte[] getNodeId(InetSocketAddress addr, int proto) {
        if (addr.isUnresolved()) {
            return getNodeId(null, addr.getPort(), proto, addr.getHostString());
        }
        return getNodeId(addr.getAddress(), addr.getPort(), proto, addr.getHostString());
    }

    public static int computeRandomIdType1(byte[] spoofKey16, byte[] ipBytes) {
        byte[] dataIn = Arrays.copyOf(spoofKey16, 16);
        int len = Math.min(ipBytes.length, 16);
        for (int i = 0; i < len; i++) {
            dataIn[i] ^= ipBytes[i];
        }
        byte[] out = md5(dataIn);
        return ((out[0] & 0xFF) << 24)
            | ((out[1] & 0xFF) << 16)
            | ((out[2] & 0xFF) << 8)
            | (out[3] & 0xFF);
    }

    public static byte[] computeRandomIdType2(byte[] spoofKey16, byte[] nodeId) {
        byte[] dataIn = Arrays.copyOf(spoofKey16, 16);
        int len = Math.min(nodeId.length, 16);
        for (int i = 0; i < len; i++) {
            dataIn[i] ^= nodeId[i];
        }
        return Arrays.copyOf(md5(dataIn), 8);
    }

    public static byte[] computeDiversifiedKey(byte[] key, int offset) {
        byte[] in = Arrays.copyOf(key, key.length + 1);
        in[key.length] = (byte) (offset & 0xFF);
        return sha1(in);
    }

    // ---- Data Model ----

    public record RequestHeader(
        long connectionId,
        int action,
        int transactionId,
        int protocolVersion,
        int vendorId,
        int network,
        int originatorVersion,
        InetSocketAddress originatorAddress,
        int originatorInstanceId,
        long originatorTime,
        int flags,
        int flags2
    ) {}

    public record ReplyHeader(
        int action,
        int transactionId,
        long connectionId,
        int protocolVersion,
        int vendorId,
        int network,
        int targetInstanceId,
        int flags,
        int flags2,
        int processingTime
    ) {}

    public record Contact(int contactType, int protocolVersion, InetSocketAddress address) {
        public byte[] nodeId() {
            return getNodeId(address, protocolVersion);
        }
    }

    public record AltContact(int networkType, int version, int age, byte[] bencodedProps) {}

    public record VivaldiEntry(int posType, byte[] data) {
        public static VivaldiEntry v1NaN() {
            try {
                ByteArrayOutputStream bos = new ByteArrayOutputStream(16);
                DataOutputStream dos = new DataOutputStream(bos);
                for (int i = 0; i < 4; i++) dos.writeFloat(Float.NaN);
                return new VivaldiEntry(1, bos.toByteArray());
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
    }

    public record TransportValue(
        int version,
        long creationTime,
        byte[] value,
        Contact originator,
        int flags,
        int lifeHours,
        int replicationControl
    ) {
        public TransportValue(int version, long creationTime, byte[] value, Contact originator, int flags) {
            this(version, creationTime, value, originator, flags & 0xFF, 0, 0xFF);
        }
    }

    public record DataPacket(
        RequestHeader header,
        int packetType,
        byte[] transferKey,
        byte[] key,
        int startPosition,
        int length,
        int totalLength,
        byte[] data
    ) {}

    // ---- Serialization Primitives ----

    public static void writeLength(DataOutputStream dos, int len, int maxLen) throws IOException {
        if (maxLen < 256) {
            dos.writeByte(len & 0xFF);
        } else if (maxLen < 65536) {
            dos.writeShort(len & 0xFFFF);
        } else {
            dos.writeInt(len);
        }
    }

    public static int readLength(DataInputStream dis, int maxLen) throws IOException {
        if (maxLen < 256) {
            return dis.readUnsignedByte();
        } else if (maxLen < 65536) {
            return dis.readUnsignedShort();
        } else {
            return dis.readInt();
        }
    }

    public static void writeByteArray(DataOutputStream dos, byte[] data, int maxLen) throws IOException {
        if (data == null) data = new byte[0];
        if (data.length > maxLen) {
            throw new IOException("Byte array length " + data.length + " exceeds max " + maxLen);
        }
        writeLength(dos, data.length, maxLen);
        dos.write(data);
    }

    public static byte[] readByteArray(DataInputStream dis, int maxLen) throws IOException {
        int len = readLength(dis, maxLen);
        if (len < 0 || len > maxLen) {
            throw new IOException("Invalid byte array length " + len + " (max " + maxLen + ")");
        }
        byte[] out = new byte[len];
        dis.readFully(out);
        return out;
    }

    public static void writeByteArrayArray(DataOutputStream dos, List<byte[]> items, int maxLen) throws IOException {
        writeLength(dos, items.size(), maxLen);
        for (byte[] item : items) {
            writeByteArray(dos, item, maxLen);
        }
    }

    public static List<byte[]> readByteArrayArray(DataInputStream dis, int maxLen) throws IOException {
        int count = readLength(dis, maxLen);
        List<byte[]> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            out.add(readByteArray(dis, maxLen));
        }
        return out;
    }

    public static void writeAddress(DataOutputStream dos, InetSocketAddress addr) throws IOException {
        if (addr == null || addr.getAddress() == null) {
            dos.write(new byte[]{0x04, 0, 0, 0, 0, 0, 0});
            return;
        }
        byte[] ip = addr.getAddress().getAddress();
        writeByteArray(dos, ip, 16);
        dos.writeShort(addr.getPort() & 0xFFFF);
    }

    public static InetSocketAddress readAddress(DataInputStream dis) throws IOException {
        byte[] ip = readByteArray(dis, 16);
        int port = dis.readUnsignedShort();
        InetAddress ia = InetAddress.getByAddress(ip);
        return new InetSocketAddress(ia, port);
    }

    public static void writeContact(DataOutputStream dos, Contact c) throws IOException {
        dos.writeByte(c.contactType() & 0xFF);
        dos.writeByte(c.protocolVersion() & 0xFF);
        writeAddress(dos, c.address());
    }

    public static Contact readContact(DataInputStream dis) throws IOException {
        int type = dis.readUnsignedByte();
        int proto = dis.readUnsignedByte();
        InetSocketAddress addr = readAddress(dis);
        return new Contact(type, proto, addr);
    }

    public static void writeContacts(DataOutputStream dos, List<Contact> contacts) throws IOException {
        writeLength(dos, contacts.size(), 65535);
        for (Contact c : contacts) {
            writeContact(dos, c);
        }
    }

    public static List<Contact> readContacts(DataInputStream dis) throws IOException {
        int count = readLength(dis, 65535);
        List<Contact> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            out.add(readContact(dis));
        }
        return out;
    }

    public static void writeAltContacts(DataOutputStream dos, List<AltContact> alts) throws IOException {
        if (alts == null) alts = Collections.emptyList();
        int n = Math.min(alts.size(), 16);
        writeLength(dos, n, 64);
        for (int i = 0; i < n; i++) {
            AltContact a = alts.get(i);
            dos.writeByte(a.networkType() & 0xFF);
            dos.writeByte(a.version() & 0xFF);
            dos.writeShort(a.age());
            writeByteArray(dos, a.bencodedProps(), 65535);
        }
    }

    public static List<AltContact> readAltContacts(DataInputStream dis) throws IOException {
        int count = readLength(dis, 64);
        List<AltContact> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int netType = dis.readUnsignedByte();
            int ver = dis.readUnsignedByte();
            int age = dis.readShort();
            byte[] props = readByteArray(dis, 65535);
            out.add(new AltContact(netType, ver, age, props));
        }
        return out;
    }

    public static void writeTransportValue(DataOutputStream dos, TransportValue v, int proto, long skew) throws IOException {
        dos.writeInt(proto >= 11 ? v.version() : 0);
        dos.writeLong(v.creationTime() + skew);
        writeByteArray(dos, v.value(), MAX_VALUE_SIZE);
        writeContact(dos, v.originator());
        dos.writeByte(v.flags() & 0xFF);
        if (proto >= 23) {
            dos.writeByte(v.lifeHours() & 0xFF);
        }
        if (proto >= 24) {
            dos.writeByte(v.replicationControl() & 0xFF);
        }
    }

    public static TransportValue readTransportValue(DataInputStream dis, int proto, long skew) throws IOException {
        int version = dis.readInt();
        long creationTime = dis.readLong() + skew;
        byte[] val = readByteArray(dis, MAX_VALUE_SIZE);
        Contact orig = readContact(dis);
        int flags = dis.readUnsignedByte();
        int lifeHours = proto >= 23 ? dis.readUnsignedByte() : 0;
        int replControl = proto >= 24 ? dis.readUnsignedByte() : 0xFF;
        return new TransportValue(version, creationTime, val, orig, flags, lifeHours, replControl);
    }

    public static void writeTransportValues(DataOutputStream dos, List<TransportValue> values, int proto, long skew) throws IOException {
        writeLength(dos, values.size(), 65535);
        for (TransportValue v : values) {
            writeTransportValue(dos, v, proto, skew);
        }
    }

    public static List<TransportValue> readTransportValues(DataInputStream dis, int proto, long skew) throws IOException {
        int count = readLength(dis, 65535);
        List<TransportValue> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            out.add(readTransportValue(dis, proto, skew));
        }
        return out;
    }

    public static void writeVivaldi(DataOutputStream dos, List<VivaldiEntry> entries, int proto) throws IOException {
        if (entries == null) entries = Collections.emptyList();
        if (proto >= 15) {
            boolean hasV1 = entries.stream().anyMatch(e -> e.posType() == 1);
            int total = entries.size() + (proto < 51 && !hasV1 ? 1 : 0);
            dos.writeByte(total & 0xFF);
            for (VivaldiEntry e : entries) {
                dos.writeByte(e.posType() & 0xFF);
                dos.writeByte(e.data().length & 0xFF);
                dos.write(e.data());
            }
            if (proto < 51 && !hasV1) {
                VivaldiEntry nan = VivaldiEntry.v1NaN();
                dos.writeByte(nan.posType());
                dos.writeByte(nan.data().length);
                dos.write(nan.data());
            }
        } else if (proto >= 10) {
            byte[] data = VivaldiEntry.v1NaN().data();
            dos.write(data);
        }
    }

    public static List<VivaldiEntry> readVivaldi(DataInputStream dis, int proto) throws IOException {
        List<VivaldiEntry> out = new ArrayList<>();
        if (proto >= 15) {
            int count = dis.readUnsignedByte();
            for (int i = 0; i < count; i++) {
                int posType = dis.readUnsignedByte();
                int size = dis.readUnsignedByte();
                byte[] data = new byte[size];
                dis.readFully(data);
                out.add(new VivaldiEntry(posType, data));
            }
        } else if (proto >= 10) {
            byte[] data = new byte[16];
            dis.readFully(data);
            out.add(new VivaldiEntry(1, data));
        }
        return out;
    }

    public static void writeUploadStatsSkipped(DataOutputStream dos, int network, int proto) throws IOException {
        if (network == NW_BIGLYBT_MAIN && proto >= 55) {
            dos.writeByte(0xFF);
        }
    }

    public static void skipUploadStatsIfPresent(DataInputStream dis, int network, int proto) throws IOException {
        if (network == NW_BIGLYBT_MAIN && proto >= 55 && dis.available() > 0) {
            int fmt = dis.readUnsignedByte();
            if (fmt == 0xFF) return;
            if (fmt == 0x02) {
                dis.readFloat(); // total_recv
                dis.readFloat(); // total_sent
                for (int round = 0; round < 2; round++) {
                    if (dis.available() <= 0) break;
                    int count = dis.readUnsignedByte();
                    for (int i = 0; i < count; i++) {
                        dis.readByte();
                        dis.readByte();
                        dis.readFloat();
                    }
                }
            }
        }
    }

    // ---- Header Read / Write ----

    public static void writeRequestHeader(DataOutputStream dos, RequestHeader h) throws IOException {
        int proto = h.protocolVersion();
        dos.writeLong(h.connectionId() | 0x8000000000000000L);
        dos.writeInt(h.action());
        dos.writeInt(h.transactionId());
        dos.writeByte(proto & 0xFF);
        if (proto >= 14) {
            dos.writeByte(h.vendorId() & 0xFF);
        }
        if (proto >= 9) {
            dos.writeInt(h.network());
            dos.writeByte(h.originatorVersion() & 0xFF);
        }
        writeAddress(dos, h.originatorAddress());
        dos.writeInt(h.originatorInstanceId());
        dos.writeLong(h.originatorTime());
        if (proto >= 51) {
            dos.writeByte(h.flags() & 0xFF);
        }
        if (proto >= 53) {
            dos.writeByte(h.flags2() & 0xFF);
        }
    }

    public static RequestHeader readRequestHeader(DataInputStream dis) throws IOException {
        long connId = dis.readLong();
        int action = dis.readInt();
        int txId = dis.readInt();
        int proto = dis.readUnsignedByte();
        int vendorId = proto >= 14 ? dis.readUnsignedByte() : VENDOR_ID_NONE;
        int network = proto >= 9 ? dis.readInt() : NW_AZ_MAIN;
        int origVer = proto >= 9 ? dis.readUnsignedByte() : proto;
        InetSocketAddress origAddr = readAddress(dis);
        int origInst = dis.readInt();
        long origTime = dis.readLong();
        int flags = proto >= 51 ? dis.readUnsignedByte() : GF_NONE;
        int flags2 = proto >= 53 ? dis.readUnsignedByte() : DEFAULT_FLAGS2;
        return new RequestHeader(connId, action, txId, proto, vendorId, network, origVer, origAddr, origInst, origTime, flags, flags2);
    }

    public static int clampProcessingTime(int ms) {
        return ms <= 0 ? 1 : Math.min(ms, 65535);
    }

    public static void writeReplyHeader(DataOutputStream dos, ReplyHeader h) throws IOException {
        int proto = h.protocolVersion();
        dos.writeInt(h.action());
        dos.writeInt(h.transactionId());
        dos.writeLong(h.connectionId());
        dos.writeByte(proto & 0xFF);
        if (proto >= 14) {
            dos.writeByte(h.vendorId() & 0xFF);
        }
        if (proto >= 9) {
            dos.writeInt(h.network());
        }
        dos.writeInt(h.targetInstanceId());
        if (proto >= 51) {
            dos.writeByte(h.flags() & 0xFF);
        }
        if (proto >= 53) {
            dos.writeByte(h.flags2() & 0xFF);
        }
        if (proto >= 54) {
            dos.writeShort(h.processingTime() & 0xFFFF);
        }
    }

    public static ReplyHeader readReplyHeader(DataInputStream dis) throws IOException {
        int action = dis.readInt();
        int txId = dis.readInt();
        long connId = dis.readLong();
        int proto = dis.readUnsignedByte();
        int vendorId = proto >= 14 ? dis.readUnsignedByte() : VENDOR_ID_NONE;
        int network = proto >= 9 ? dis.readInt() : NW_AZ_MAIN;
        int targetInst = dis.readInt();
        int flags = proto >= 51 ? dis.readUnsignedByte() : GF_NONE;
        int flags2 = proto >= 53 ? dis.readUnsignedByte() : DEFAULT_FLAGS2;
        int procTime = proto >= 54 ? dis.readUnsignedShort() : 0;
        return new ReplyHeader(action, txId, connId, proto, vendorId, network, targetInst, flags, flags2, procTime);
    }

    // ---- Packet Builders ----

    public static byte[] encodePingRequest(RequestHeader h) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(64);
            DataOutputStream dos = new DataOutputStream(bos);
            writeRequestHeader(dos, h);
            if (h.protocolVersion() >= 52) {
                dos.writeByte(0); // alt_req_count = 0
            }
            writeUploadStatsSkipped(dos, h.network(), h.protocolVersion());
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodePingReply(ReplyHeader h, List<VivaldiEntry> vivaldi, List<AltContact> alts) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(64);
            DataOutputStream dos = new DataOutputStream(bos);
            writeReplyHeader(dos, h);
            if (h.protocolVersion() >= 10) {
                writeVivaldi(dos, vivaldi, h.protocolVersion());
            }
            if (h.protocolVersion() >= 52) {
                writeAltContacts(dos, alts);
            }
            writeUploadStatsSkipped(dos, h.network(), h.protocolVersion());
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeFindNodeRequest(RequestHeader h, byte[] targetId, int nodeStatus, int estDhtSize) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(96);
            DataOutputStream dos = new DataOutputStream(bos);
            writeRequestHeader(dos, h);
            writeByteArray(dos, targetId, 64);
            if (h.protocolVersion() >= 22) {
                dos.writeInt(nodeStatus);
                dos.writeInt(estDhtSize);
            }
            writeUploadStatsSkipped(dos, h.network(), h.protocolVersion());
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeFindNodeReply(ReplyHeader h, int randomId, int nodeStatus, int estDhtSize,
                                             List<VivaldiEntry> vivaldi, List<Contact> contacts) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(256);
            DataOutputStream dos = new DataOutputStream(bos);
            writeReplyHeader(dos, h);
            if (h.protocolVersion() >= 7) {
                dos.writeInt(randomId);
            }
            if (h.protocolVersion() >= 12) {
                dos.writeInt(nodeStatus);
            }
            if (h.protocolVersion() >= 13) {
                dos.writeInt(estDhtSize);
            }
            if (h.protocolVersion() >= 10) {
                writeVivaldi(dos, vivaldi, h.protocolVersion());
            }
            writeContacts(dos, contacts);
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeFindValueRequest(RequestHeader h, byte[] keyId, int flags, int maxValues) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(96);
            DataOutputStream dos = new DataOutputStream(bos);
            writeRequestHeader(dos, h);
            writeByteArray(dos, keyId, 64);
            dos.writeByte(flags & 0xFF);
            dos.writeByte(maxValues & 0xFF);
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeFindValueReplyValues(ReplyHeader h, boolean hasContinuation, int divType,
                                                    List<TransportValue> values, long clockSkew) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(512);
            DataOutputStream dos = new DataOutputStream(bos);
            writeReplyHeader(dos, h);
            if (h.protocolVersion() >= 6) {
                dos.writeBoolean(hasContinuation);
            }
            dos.writeBoolean(true); // is_value = true
            if (h.protocolVersion() >= 6) {
                dos.writeByte(divType & 0xFF);
            }
            // Clock-skew sign convention: outgoing FIND_VALUE reply subtracts clockSkew
            writeTransportValues(dos, values, h.protocolVersion(), -clockSkew);
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeFindValueReplyContacts(ReplyHeader h, List<Contact> contacts, List<VivaldiEntry> vivaldi) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(256);
            DataOutputStream dos = new DataOutputStream(bos);
            writeReplyHeader(dos, h);
            if (h.protocolVersion() >= 6) {
                dos.writeBoolean(false); // has_continuation
            }
            dos.writeBoolean(false); // is_value = false
            writeContacts(dos, contacts);
            if (h.protocolVersion() >= 16) {
                writeVivaldi(dos, vivaldi, h.protocolVersion());
            }
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeStoreRequest(RequestHeader h, int randomId, List<byte[]> keys,
                                            List<List<TransportValue>> valueSets) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(512);
            DataOutputStream dos = new DataOutputStream(bos);
            writeRequestHeader(dos, h);
            if (h.protocolVersion() >= 7) {
                dos.writeInt(randomId);
            }
            writeByteArrayArray(dos, keys, MAX_KEYS_PER_PACKET);
            writeLength(dos, valueSets.size(), MAX_VALUES_PER_KEY);
            for (List<TransportValue> vs : valueSets) {
                writeTransportValues(dos, vs, h.protocolVersion(), 0);
            }
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeStoreReply(ReplyHeader h, byte[] diversifyBytes) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(64);
            DataOutputStream dos = new DataOutputStream(bos);
            writeReplyHeader(dos, h);
            if (h.protocolVersion() >= 6) {
                writeByteArray(dos, diversifyBytes, MAX_KEYS_PER_PACKET);
            }
            writeUploadStatsSkipped(dos, h.network(), h.protocolVersion());
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeErrorReply(ReplyHeader h, int errorType, InetSocketAddress wrongOriginator) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(64);
            DataOutputStream dos = new DataOutputStream(bos);
            writeReplyHeader(dos, h);
            dos.writeInt(errorType);
            if (errorType == ET_ORIGINATOR_ADDRESS_WRONG) {
                writeAddress(dos, wrongOriginator);
            }
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeDataPacket(DataPacket pkt) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(128 + (pkt.data() == null ? 0 : pkt.data().length));
            DataOutputStream dos = new DataOutputStream(bos);
            RequestHeader h = pkt.header();
            writeRequestHeader(dos, h);
            dos.writeByte(pkt.packetType() & 0xFF);
            writeByteArray(dos, pkt.transferKey(), 64);
            int keyMax = h.protocolVersion() >= 24 ? 255 : 64;
            writeByteArray(dos, pkt.key(), keyMax);
            dos.writeInt(pkt.startPosition());
            dos.writeInt(pkt.length());
            dos.writeInt(pkt.totalLength());
            writeByteArray(dos, pkt.data() == null ? new byte[0] : pkt.data(), 65535);
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static DataPacket decodeDataPacket(DataInputStream dis, RequestHeader h) throws IOException {
        int packetType = dis.readUnsignedByte();
        byte[] transferKey = readByteArray(dis, 64);
        int keyMax = h.protocolVersion() >= 24 ? 255 : 64;
        byte[] key = readByteArray(dis, keyMax);
        int startPos = dis.readInt();
        int len = dis.readInt();
        int totalLen = dis.readInt();
        byte[] data = readByteArray(dis, 65535);
        return new DataPacket(h, packetType, transferKey, key, startPos, len, totalLen, data);
    }

    /**
     * Encodes QUERY_STORE reply preserving BiglyBT's exact bitmap quirk:
     * bitmap length MUST be {@code size} bytes (not ceil(size/8)), with MSB-first bits.
     */
    public static byte[] encodeQueryStoreReply(ReplyHeader h, int headerLength, List<byte[]> entries, boolean[] present) {
        try {
            int size = present.length;
            ByteArrayOutputStream bos = new ByteArrayOutputStream(64 + size);
            DataOutputStream dos = new DataOutputStream(bos);
            writeReplyHeader(dos, h);
            dos.writeShort(size);
            if (size > 0) {
                dos.writeByte(headerLength & 0xFF);
                byte[] bitmap = new byte[size]; // Quirk #1: size bytes, NOT (size + 7) / 8
                for (int i = 0; i < size; i++) {
                    if (present[i]) {
                        bitmap[i >> 3] |= (byte) (0x80 >> (i & 7));
                    }
                }
                dos.write(bitmap);
                int entryIdx = 0;
                for (int i = 0; i < size; i++) {
                    if (present[i]) {
                        dos.write(entries.get(entryIdx++));
                    }
                }
            }
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] encodeStatsReply(ReplyHeader h, int statsType, long dbValues, int routerNodes, int routerContacts, String version) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(256);
            DataOutputStream dos = new DataOutputStream(bos);
            writeReplyHeader(dos, h);
            int proto = h.protocolVersion();
            if (proto >= 15) {
                dos.writeInt(statsType);
            }
            if (proto < 15 || statsType == STATS_TYPE_ORIGINAL) {
                dos.writeLong(dbValues);
                dos.writeLong(routerNodes);
                dos.writeLong(routerNodes);
                dos.writeLong(routerContacts);
                for (int i = 4; i < 17; i++) dos.writeLong(0L);
                writeByteArray(dos, version.getBytes(StandardCharsets.US_ASCII), 64);
                dos.writeLong(0L); // router_uptime
                dos.writeInt(1);   // router_count
                if (proto >= 14) {
                    dos.writeLong(0L); // db_keys_blocked
                    dos.writeLong(0L); // total_key_blocks_recv
                }
                if (proto >= 20) {
                    dos.writeLong(dbValues); // db_key_count
                    dos.writeLong(dbValues); // db_value_count
                    dos.writeLong(0L);       // db_store_size
                    dos.writeLong(0L);       // db_key_div_freq_count
                    dos.writeLong(0L);       // db_key_div_size_count
                }
            } else {
                writeByteArray(dos, new byte[0], 65535);
            }
            return bos.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
