#include "biglybt/azdht.hpp"
#include "biglybt/bencode.hpp"
#include "biglybt/comments.hpp"
#include "biglybt/crypto.hpp"
#include "biglybt/ddb.hpp"
#include "biglybt/msgsync.hpp"
#include "biglybt/rating.hpp"
#include "biglybt/tags.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace biglybt;

namespace {

std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop.store(true); }

std::map<std::string, std::string> parse_flags(int argc, char** argv, int start = 2) {
    std::map<std::string, std::string> out;
    for (int i = start; i < argc; ++i) {
        std::string a = argv[i];
        if (a.rfind("--", 0) == 0) {
            std::string k = a.substr(2);
            if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) {
                out[k] = argv[++i];
            } else {
                out[k] = "1";
            }
        }
    }
    return out;
}

std::string get_opt(const std::map<std::string, std::string>& m, const std::string& k, const std::string& def = "") {
    auto it = m.find(k);
    return it != m.end() ? it->second : def;
}

crypto::Hash20 parse_infohash(const std::string& hex) {
    auto b = crypto::hex_decode(hex);
    if (b.size() != 20) throw std::runtime_error("infohash must be 40 hex chars (20 bytes)");
    crypto::Hash20 h{};
    std::memcpy(h.data(), b.data(), 20);
    return h;
}

std::vector<std::string> split_csv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, ',')) {
        if (!item.empty()) out.push_back(item);
    }
    return out;
}

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << (msg) << "\n";                                  \
            return 1;                                                                 \
        }                                                                             \
        std::cout << "[PASS] " << (msg) << "\n";                                      \
    } while (0)

int run_selftest() {
    // 1. Bencode canonical encoding/decoding
    {
        bencode::Dict d;
        d["s"] = bencode::Value(5);
        d["n"] = bencode::Value("Anonymous");
        d["c"] = bencode::Value("Clean, fast seed.");
        std::string enc = bencode::encode(bencode::Value(d));
        CHECK(enc == "d1:c17:Clean, fast seed.1:n9:Anonymous1:si5ee", "Bencode canonical rating vector");
        auto dec = bencode::decode(enc);
        CHECK(dec.get_int("s") == 5 && dec.get_bytes("n") == "Anonymous", "Bencode round-trip decode");
    }

    // 2. HANDLER_BASE_KEY_BYTES & channel key derivation test vectors
    {
        auto base = crypto::hex_encode(crypto::msgsync_handler_base_key());
        CHECK(base == "d436931dfa3b4cfd58c33493cf866fb4507d034c", "HANDLER_BASE_KEY_BYTES vector");

        struct Vec { const char* key; const char* listen; const char* peek; const char* secret; };
        const Vec vecs[] = {
            {"BiglyBT: General: Help",
             "ca96a995fb8c9f0524ee1e0f3100eedd6792e6ed",
             "ca97a995fb8c9f0524ee1e0f3100eedd6792e6ed",
             "5486c483a44d935fc80568ecdb671cb4"},
            {"General: Help",
             "dfd0e6e1a179a786c2a6a6ed0af702fdbd9531f5",
             "dfd1e6e1a179a786c2a6a6ed0af702fdbd9531f5",
             "b89f28a2e65166b69149b3363f397fab"},
            {"BiglyBT: General: Announce",
             "6cfcb4795d7f1a5d19a1688cee31b5be7e455e2a",
             "6cfdb4795d7f1a5d19a1688cee31b5be7e455e2a",
             "4d280f4fbcac7fcc2f654dcd0479f4b1"},
            {"BiglyBT: Beta: Chat",
             "e6b49e17aab005d79a14e71495334f38b239d668",
             "e6b59e17aab005d79a14e71495334f38b239d668",
             "c9ce5b1301ef0487c12435915be3c6f6"},
        };
        for (const auto& v : vecs) {
            auto ck = crypto::derive_channel_keys(v.key);
            bool ok = (crypto::hex_encode(ck.dht_listen_key) == v.listen) &&
                      (crypto::hex_encode(ck.peek_xfer_key) == v.peek) &&
                      (crypto::hex_encode(ck.general_secret) == v.secret);
            CHECK(ok, std::string("Channel key vector: ") + v.key);
        }
    }

    // 3. prime192v2 curve & ECDSA-SHA1 sign/verify
    {
        CHECK(crypto::verify_prime192v2_params(), "prime192v2 domain params (n * G = O)");
        auto kp = crypto::ECKeyPair::generate();
        CHECK(kp.pubkey_uncomp.size() == 49 && kp.pubkey_uncomp[0] == 0x04, "prime192v2 49B uncompressed pubkey");
        crypto::Bytes msg = {'h', 'e', 'l', 'l', 'o', ' ', 'b', 'i', 'g', 'l', 'y', 'b', 't'};
        auto sig = crypto::ecdsa_sha1_sign(kp, msg);
        CHECK(crypto::ecdsa_sha1_verify(kp.pubkey_uncomp, msg, sig), "prime192v2 ECDSA-SHA1 verify OK");
        msg[0] ^= 0x01;
        CHECK(!crypto::ecdsa_sha1_verify(kp.pubkey_uncomp, msg, sig), "prime192v2 ECDSA-SHA1 tamper rejected");
    }

    // 4. AES-128-CBC / AES-192-CBC & gzip
    {
        crypto::Bytes key16 = crypto::random_bytes(16);
        crypto::Bytes plain = {'t', 'e', 's', 't', '-', 'p', 'a', 'y', 'l', 'o', 'a', 'd'};
        auto frame = crypto::encrypt_frame(key16, plain);
        CHECK(crypto::decrypt_frame(key16, frame) == plain, "AES-128-CBC frame round-trip");

        crypto::Bytes key24 = crypto::fix_secret(key16);
        CHECK(key24.size() == 24, "fix_secret pads to 24 bytes");
        auto frame24 = crypto::encrypt_frame(key24, plain);
        CHECK(crypto::decrypt_frame(key24, frame24) == plain, "AES-192-CBC frame round-trip");

        auto gz = crypto::gzip_compress(plain);
        CHECK(crypto::gzip_decompress(gz) == plain, "gzip zlib round-trip");
    }

    // 5. BloomFilterAddOnly
    {
        crypto::BloomFilterAddOnly bf(129);
        bf.add("msg-alpha");
        bf.add("msg-beta");
        CHECK(bf.contains("msg-alpha") && bf.contains("msg-beta") && !bf.contains("msg-gamma"),
              "BloomFilterAddOnly membership");
        auto bf2 = crypto::BloomFilterAddOnly::from_bencode(bf.to_bencode());
        CHECK(bf2.max_bits() == 129 && bf2.count() == 2 && bf2.contains("msg-alpha"),
              "BloomFilterAddOnly bencode round-trip");
    }

    // 6. PRUDP Request (44B IPv4 / 56B IPv6) & Reply (30B) headers
    {
        azdht::RequestHeader rh4;
        rh4.connection_id = azdht::make_connection_id();
        rh4.action = azdht::ACT_REQUEST_PING;
        rh4.transaction_id = 42;
        rh4.originator_address = {"127.0.0.1", 6881};
        azdht::ByteWriter w4;
        rh4.encode(w4);
        CHECK(w4.data().size() == 44, "PRUDP IPv4 Request header == 44 bytes");

        azdht::RequestHeader rh6 = rh4;
        rh6.originator_address = {"::1", 6881};
        azdht::ByteWriter w6;
        rh6.encode(w6);
        CHECK(w6.data().size() == 56, "PRUDP IPv6 Request header == 56 bytes");

        azdht::ReplyHeader rep;
        rep.action = azdht::ACT_REPLY_PING;
        rep.transaction_id = 42;
        rep.connection_id = rh4.connection_id;
        azdht::ByteWriter wr;
        rep.encode(wr);
        CHECK(wr.data().size() == 30, "PRUDP Reply header == 30 bytes");

        azdht::ByteReader rr(wr.data());
        auto rep_dec = azdht::ReplyHeader::decode(rr);
        CHECK(rep_dec.action == azdht::ACT_REPLY_PING && rep_dec.transaction_id == 42,
              "PRUDP Reply header decode round-trip");
    }

    // 7. Rating & Tags & Comments codecs
    {
        auto ih = crypto::sha1("example-torrent-info");
        auto rkey = rating::rating_raw_key(ih);
        CHECK(rkey.size() == 27, "azrating raw_key == 27 bytes");
        auto mean_agg = rating::aggregate({{5, "a", ""}, {5, "b", ""}, {4, "c", ""}});
        CHECK(mean_agg.count == 3 && mean_agg.mean_truncated == 4.6, "azrating truncated mean (14/3 -> 4.6)");

        auto tkey = tags::assoc_raw_key(ih);
        CHECK(tkey.size() == 53 && tkey.rfind("az:rcm:assoc:", 0) == 0, "tag exchange raw_key == 53 bytes");
        auto blob = tags::encode_tag_blob({"Linux", "ISO", "_hybrid_"}, false);
        auto tdec = tags::decode_tag_blob(blob);
        CHECK(tdec.size() == 3 && tags::filter_user_tags(tdec).size() == 2,
              "tag blob codec & synthetic filter");

        CHECK(!comments::torrent_channel_key("Secret", ih, true).has_value(),
              "private torrent disables comment channel");
        auto ch = comments::torrent_channel_key("Ubuntu", ih, false);
        CHECK(ch.has_value() && ch->rfind("Download: Ubuntu {", 0) == 0,
              "public torrent comment channel key");
    }

    // 8. Full 2-node loopback test: DDB + Rating + Tags + Chat (azmsgsync) + Comments cross-post
    {
        azdht::AzDhtNode n1(0, azdht::NW_BIGLYBT_MAIN, "127.0.0.1");
        azdht::AzDhtNode n2(0, azdht::NW_BIGLYBT_MAIN, "127.0.0.1");
        n1.start();
        n2.start();

        CHECK(n2.bootstrap(n1.self_endpoint(), 2000), "Loopback AzDHT ping/findNode bootstrap");

        // DDB put/get
        ddb::put(n1, "sdk-test-key", "sdk-test-val", azdht::FLAG_SINGLE_VALUE, 2000);
        auto ddb_vals = ddb::get(n2, "sdk-test-key", azdht::FLAG_SINGLE_VALUE, 10, 2000);
        bool ddb_ok = false;
        for (const auto& tv : ddb_vals) {
            std::string s(reinterpret_cast<const char*>(tv.value.data()), tv.value.size());
            if (s == "sdk-test-val") ddb_ok = true;
        }
        CHECK(ddb_ok, "Loopback DDB put/get");

        // Rating put/get
        auto ih = crypto::sha1("loopback-infohash");
        rating::put(n1, ih, {5, "Alice", "Fast seed!"}, 2000);
        auto r_vals = rating::get(n2, ih, 2000);
        CHECK(!r_vals.empty() && r_vals[0].score == 5 && r_vals[0].comment == "Fast seed!",
              "Loopback azrating put/get");

        // Tags put/get
        tags::AssocRecord rec;
        rec.title = "Loopback ISO";
        rec.rand_id = 123;
        rec.hash = ih;
        rec.source_tags = {"linux", "iso"};
        rec.bucket = 42;
        tags::put(n1, ih, rec, 2000);
        auto t_vals = tags::get(n2, ih, 2000);
        CHECK(!t_vals.empty() && t_vals[0].title == "Loopback ISO" && t_vals[0].source_tags.size() == 2,
              "Loopback Tag Exchange put/get");

        // Chat (azmsgsync) + Comments cross-post + Peek
        auto ch_key = *comments::torrent_channel_key("Loopback ISO", ih, false);
        msgsync::MsgSyncClient c1(n1, ch_key, "Alice");
        msgsync::MsgSyncClient c2(n2, ch_key, "Bob");
        c1.start();
        c2.start();
        c1.post_message("Hello from Alice!");
        comments::crosspost_rating(c1, 5, "Great!", "Alice");

        auto peek = c2.peek_peer(n1.self_endpoint(), 2000);
        CHECK(peek.has_value() && peek->msg_count == 2, "Loopback msgsync Peek RPC");

        size_t synced = c2.sync_with_peer(n1.self_endpoint(), 2000);
        auto msgs = c2.messages();
        bool has_crosspost = false;
        for (const auto& m : msgs) {
            if (m.origin_flag == comments::ORIGIN_RATINGS && m.text == "Rating: 5, Great!") {
                has_crosspost = true;
            }
        }
        CHECK(synced == 2 && msgs.size() == 2 && has_crosspost,
              "Loopback msgsync sync + prime192v2 verify + rating cross-post");

        CHECK(msgs.front().contact.has_value(), "Author contact in sync reply");
        msgsync::ChatMessage author;
        author.pubkey.resize(49);
        author.pubkey[8] = 0xa5;
        author.pubkey[9] = 0x6c;
        author.pubkey[10] = 0x73;
        CHECK(author.display_name() == "A56C73", "Public key display name");
        auto reply = c2.post_message("Reply");
        CHECK(msgs.front().previous.empty() && msgs.front().seq == 0 &&
              reply.previous.size() == 12 && reply.previous == msgs.back().conversation_id() &&
              reply.seq == 3, "Conversation link to remote author");
        auto parent = msgs.front(), child = msgs.back(), sibling = reply;
        parent.received_ms = 30;
        child.received_ms = 10;
        sibling.received_ms = 5;
        sibling.previous = parent.msg_id; // legacy eight-byte reference
        auto ordered = msgsync::conversation_order({sibling, child, parent});
        CHECK(ordered[0].msg_id == parent.msg_id && ordered[1].msg_id == child.msg_id &&
              ordered[2].msg_id == sibling.msg_id, "Late parent and fork ordering");
        c1.stop();
        c2.stop();
        n1.stop();
        n2.stop();
    }

    std::cout << "ALL SELFTESTS PASSED!\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <selftest|daemon|ping|ddb-put|ddb-get|rating-put|rating-get|tags-put|tags-get|chat-send|chat-sync> [options]\n";
        return 1;
    }

    std::string cmd = argv[1];
    auto flags = parse_flags(argc, argv, 2);

    try {
        if (cmd == "selftest") {
            return run_selftest();
        }

        uint16_t port = static_cast<uint16_t>(std::stoi(get_opt(flags, "port", "0")));
        int32_t net = std::stoi(get_opt(flags, "network", "4"));
        std::string bootstrap_s = get_opt(flags, "bootstrap");

        azdht::AzDhtNode node(port, net);
        node.start();
        std::cout << "Node started on port " << node.port() << " (network=" << net << ")\n";

        if (!bootstrap_s.empty()) {
            auto bep = azdht::Endpoint::parse(bootstrap_s);
            if (!node.bootstrap(bep, 3000)) {
                std::cerr << "Warning: bootstrap " << bep.to_string() << " did not respond\n";
            }
        }

        if (cmd == "ping") {
            auto bep = azdht::Endpoint::parse(bootstrap_s);
            bool ok = node.ping(bep, 3000);
            std::cout << (ok ? "PONG from " : "TIMEOUT from ") << bep.to_string() << "\n";
            return ok ? 0 : 1;
        }

        if (cmd == "daemon") {
            std::string ch = get_opt(flags, "channel", "BiglyBT: General: Help");
            std::string nick = get_opt(flags, "nick", "BiglyBTSDK");
            int duration = std::stoi(get_opt(flags, "duration", "0"));
            msgsync::MsgSyncClient chat(node, ch, nick);
            chat.start();
            std::signal(SIGINT, on_signal);
            std::signal(SIGTERM, on_signal);
            auto start = std::chrono::steady_clock::now();
            while (!g_stop.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                if (duration > 0) {
                    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::steady_clock::now() - start)
                                       .count();
                    if (elapsed >= duration) break;
                }
            }
            chat.stop();
            return 0;
        }

        if (cmd == "ddb-put") {
            uint16_t f = static_cast<uint16_t>(std::stoi(get_opt(flags, "flags", "0")));
            size_t n = ddb::put(node, get_opt(flags, "key"), get_opt(flags, "value"), f);
            std::cout << "Stored to " << n << " remote node(s)\n";
            return 0;
        }

        if (cmd == "ddb-get") {
            auto vals = ddb::get(node, get_opt(flags, "key"));
            std::cout << "Found " << vals.size() << " value(s)\n";
            for (const auto& tv : vals) {
                std::cout << std::string(reinterpret_cast<const char*>(tv.value.data()), tv.value.size()) << "\n";
            }
            return 0;
        }

        if (cmd == "rating-put") {
            auto ih = parse_infohash(get_opt(flags, "infohash"));
            rating::RatingRecord rec;
            rec.score = std::stoi(get_opt(flags, "score"));
            rec.nick = get_opt(flags, "nick", "");
            rec.comment = get_opt(flags, "comment", "");
            size_t n = rating::put(node, ih, rec);
            std::cout << "Published rating to " << n << " remote node(s)\n";
            return 0;
        }

        if (cmd == "rating-get") {
            auto ih = parse_infohash(get_opt(flags, "infohash"));
            auto recs = rating::get(node, ih);
            auto agg = rating::aggregate(recs);
            std::cout << "Ratings: " << agg.count << " mean=" << std::fixed << std::setprecision(1) << agg.mean_truncated << "\n";
            for (const auto& r : recs) {
                std::cout << "  [" << r.score << "/5] " << r.nick << ": " << r.comment << "\n";
            }
            return 0;
        }

        if (cmd == "tags-put") {
            auto ih = parse_infohash(get_opt(flags, "infohash"));
            tags::AssocRecord rec;
            rec.title = get_opt(flags, "title");
            rec.rand_id = 42;
            rec.hash = ih;
            rec.source_tags = split_csv(get_opt(flags, "tags"));
            rec.bucket = 0;
            size_t n = tags::put(node, ih, rec);
            std::cout << "Published tags to " << n << " remote node(s)\n";
            return 0;
        }

        if (cmd == "tags-get") {
            auto ih = parse_infohash(get_opt(flags, "infohash"));
            auto recs = tags::get(node, ih);
            std::cout << "Found " << recs.size() << " assoc record(s)\n";
            for (const auto& r : recs) {
                std::cout << "  title=\"" << r.title << "\" tags=";
                for (const auto& t : tags::filter_user_tags(r.source_tags)) std::cout << t << ",";
                std::cout << "\n";
            }
            return 0;
        }

        if (cmd == "chat-send") {
            std::string ch = get_opt(flags, "channel");
            std::string nick = get_opt(flags, "nick", "BiglyBTSDK");
            std::string text = get_opt(flags, "msg");
            std::string peer_s = get_opt(flags, "peer");
            int wait_s = std::stoi(get_opt(flags, "wait", "2"));

            msgsync::MsgSyncClient chat(node, ch, nick);
            chat.start();
            auto msg = chat.post_message(text, nick);
            if (!bootstrap_s.empty()) chat.announce_to_dht(1500);
            std::cout << "Posted msg_id=" << crypto::hex_encode(msg.msg_id) << "\n";
            if (!peer_s.empty()) {
                chat.sync_with_peer(azdht::Endpoint::parse(peer_s), 5000);
            } else if (!bootstrap_s.empty()) {
                int attempts = 0;
                for (const auto& peer : chat.discover_peers(1500)) {
                    if (peer == node.self_endpoint()) continue;
                    chat.sync_with_peer(peer, 3000);
                    if (++attempts == 3) break;
                }
            }
            if (wait_s > 0) std::this_thread::sleep_for(std::chrono::seconds(wait_s));
            chat.stop();
            return 0;
        }

        if (cmd == "chat-sync") {
            std::string ch = get_opt(flags, "channel");
            std::string peer_s = get_opt(flags, "peer");
            int wait_s = std::stoi(get_opt(flags, "wait", "2"));

            msgsync::MsgSyncClient chat(node, ch);
            chat.start();
            if (!peer_s.empty()) {
                auto added = chat.sync_with_peer(azdht::Endpoint::parse(peer_s), 5000);
                std::cout << "Synced " << added << " message(s) from " << peer_s << "\n";
            } else if (!bootstrap_s.empty()) {
                for (const auto& peer : chat.discover_peers(1500)) {
                    if (chat.sync_with_peer(peer, 3000)) break;
                }
            }
            if (wait_s > 0) std::this_thread::sleep_for(std::chrono::seconds(wait_s));
            std::cout << "MESSAGES count=" << chat.messages().size() << "\n";
            for (const auto& m : chat.messages()) {
                std::cout << "[" << m.display_name() << "] " << m.text << "\n";
            }
            chat.stop();
            return 0;
        }

        std::cerr << "Unknown command: " << cmd << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
}
