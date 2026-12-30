import com.biglybt.sdk.*;
import java.io.*;
import java.net.*;
import java.util.*;

final class Metadata {
    static byte[] hash(String input) {
        String s = input.strip();
        if (!s.matches("[a-fA-F0-9]{40}"))
            throw new IllegalArgumentException("请输入 40 位十六进制 infohash");
        return HexFormat.of().parseHex(s);
    }

    static String lookup(byte[] hash) throws IOException {
        var url = new URL("https://itorrents.org/torrent/" + AzDhtCodec.bytesToUpperHex(hash) + ".torrent");
        var conn = (HttpURLConnection) url.openConnection();
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(8000);
        try (var in = conn.getInputStream()) {
            int limit = 8 * 1024 * 1024;
            byte[] data = in.readNBytes(limit + 1);
            if (data.length > limit) throw new IOException("元数据过大");
            return name(data, hash);
        } finally {
            conn.disconnect();
        }
    }

    // Hash the original info dictionary bytes, preserving binary keys and ordering.
    static String name(byte[] data, byte[] hash) throws IOException {
        int[] pos = {1};
        if (data.length > 0 && data[0] == 'd') {
            while (pos[0] < data.length && data[pos[0]] != 'e') {
                String key = Bencode.asString(Bencode.decodePrefix(data, pos[0], pos));
                int start = pos[0];
                Object value = Bencode.decodePrefix(data, start, pos);
                if (!"info".equals(key)) continue;
                if (!Arrays.equals(hash, AzDhtCodec.sha1(Arrays.copyOfRange(data, start, pos[0]))))
                    throw new IOException("元数据与 infohash 不匹配");
                var info = Bencode.asDict(value);
                if (Bencode.asInt(info.get("private"), 0) != 0)
                    throw new IOException("私有种子没有公共评论区");
                String name = Bencode.asString(info.getOrDefault("name.utf-8", info.get("name")));
                if (name != null && !name.isBlank()) return name;
                break;
            }
        }
        throw new IOException("未找到种子原名");
    }
}
