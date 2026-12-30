#include "biglybt/msgsync.hpp"

#include <algorithm>
#include <functional>
#include <limits>
#include <cstring>
#include <ctime>
#include <stdexcept>

namespace biglybt::msgsync {

namespace {

int64_t current_tz_offset_sec() {
    std::time_t now = std::time(nullptr);
    std::tm local_tm{};
    localtime_r(&now, &local_tm);
    return static_cast<int64_t>(local_tm.tm_gmtoff);
}

crypto::Bytes str_to_bytes(const std::string& s) {
    return crypto::Bytes(reinterpret_cast<const uint8_t*>(s.data()),
                         reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

std::string bytes_to_str(const crypto::Bytes& b) {
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

crypto::Bytes bloom_item_key(const crypto::Bytes& salt, crypto::Bytes out) {
    for (size_t i = 0; i < std::min(salt.size(), out.size()); ++i) out[i] ^= salt[i];
    return out;
}

} // namespace

std::string ChatMessage::dedup_key() const {
    return crypto::hex_encode(node_uid) + ":" + crypto::hex_encode(msg_id);
}

std::string ChatMessage::display_name() const {
    if (nick.find_first_not_of(" \t\r\n") != std::string::npos) return nick;
    if (pubkey.size() < 11) return "000000";
    constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    for (size_t i = 8; i < 11; ++i) {
        out += hex[pubkey[i] >> 4];
        out += hex[pubkey[i] & 15];
    }
    return out;
}

bencode::Value ChatMessage::to_bencode() const {
    bencode::Dict d;
    d["u"] = bencode::bytes_from_vec(node_uid);
    d["i"] = bencode::bytes_from_vec(msg_id);
    d["c"] = bencode::bytes_from_vec(content);
    d["s"] = bencode::bytes_from_vec(signature);
    int64_t age = age_secs;
    if (received_ms > 0) {
        age = std::max<int64_t>(0, (azdht::now_ms() - received_ms) / 1000);
    }
    d["a"] = bencode::Value(age);
    if (!history.empty()) d["h"] = bencode::bytes_from_vec(history);
    if (contact) d["k"] = *contact;
    if (!pubkey.empty()) d["p"] = bencode::bytes_from_vec(pubkey);
    return bencode::Value(std::move(d));
}

void ChatMessage::decode_content() {
    if (content.empty()) return;
    try {
        auto v = bencode::decode(bytes_to_str(content));
        if (!v.is_dict()) return;
        if (auto m = v.get_bytes("msg")) text = *m;
        if (auto n = v.get_bytes("nick")) nick = *n;
        if (auto pre = v.get_bytes("pre")) previous = bencode::vec_from_bytes(*pre);
        if (auto sq = v.get_int("seq")) seq = *sq;
        if (auto zo = v.get_int("zo")) tz_offset_sec = *zo;
        if (const auto* f = v.get("f"); f && f->is_dict()) {
            if (auto o = f->get_int("o")) origin_flag = *o;
        }
    } catch (...) {
        // Leave decoded fields empty if non-bencode content
    }
}

std::optional<ChatMessage> ChatMessage::from_bencode(const bencode::Value& v, bool verify_sig) {
    if (!v.is_dict()) return std::nullopt;
    auto u = v.get_bytes("u");
    auto id = v.get_bytes("i");
    auto c = v.get_bytes("c");
    auto s = v.get_bytes("s");
    if (!u || !id || !c || !s) return std::nullopt;
    if (c->size() > MAX_MESSAGE_SIZE) return std::nullopt;

    ChatMessage msg;
    msg.node_uid = bencode::vec_from_bytes(*u);
    msg.msg_id = bencode::vec_from_bytes(*id);
    msg.content = bencode::vec_from_bytes(*c);
    msg.signature = bencode::vec_from_bytes(*s);
    msg.age_secs = v.get_int("a").value_or(0);
    msg.received_ms = azdht::now_ms() - msg.age_secs * 1000;
    if (auto h = v.get_bytes("h")) msg.history = bencode::vec_from_bytes(*h);
    if (auto k = v.get("k"); k && k->is_dict()) msg.contact = *k;
    if (auto p = v.get_bytes("p")) msg.pubkey = bencode::vec_from_bytes(*p);

    if (verify_sig && !msg.pubkey.empty()) {
        auto sig_input = MsgSyncClient::build_sig_input(msg.node_uid, msg.msg_id, msg.content);
        if (!crypto::ecdsa_sha1_verify(msg.pubkey, sig_input, msg.signature)) {
            return std::nullopt;
        }
    }
    msg.decode_content();
    return msg;
}

crypto::Bytes MsgSyncClient::build_sig_input(const crypto::Bytes& node_uid,
                                             const crypto::Bytes& msg_id,
                                             const crypto::Bytes& content) {
    crypto::Bytes out;
    out.reserve(node_uid.size() + msg_id.size() + content.size());
    out.insert(out.end(), node_uid.begin(), node_uid.end());
    out.insert(out.end(), msg_id.begin(), msg_id.end());
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

MsgSyncClient::MsgSyncClient(azdht::AzDhtNode& dht, std::string channel_key, std::string nick)
    : dht_(dht),
      channel_key_(std::move(channel_key)),
      nick_(std::move(nick)),
      keys_(crypto::derive_channel_keys(channel_key_)),
      uid_(crypto::random_bytes(8)),
      kp_(crypto::ECKeyPair::generate()) {}

MsgSyncClient::~MsgSyncClient() { stop(); }

void MsgSyncClient::start() {
    if (started_) return;
    azdht::TransferHandler listen_h;
    listen_h.on_write = [this](const azdht::Endpoint& from, const crypto::Bytes& key, const crypto::Bytes& data) {
        return handle_call(from, key, data);
    };
    dht_.register_transfer_handler(keys_.dht_listen_key, std::move(listen_h));

    azdht::TransferHandler peek_h;
    peek_h.on_read = [this](const azdht::Endpoint& from, const crypto::Bytes& key) {
        return handle_peek(from, key);
    };
    dht_.register_transfer_handler(keys_.peek_xfer_key, std::move(peek_h));
    started_ = true;
}

void MsgSyncClient::stop() {
    if (!started_) return;
    dht_.unregister_transfer_handler(keys_.dht_listen_key);
    dht_.unregister_transfer_handler(keys_.peek_xfer_key);
    started_ = false;
}

size_t MsgSyncClient::announce_to_dht(int timeout_ms) {
    bencode::Dict d;
    d["u"] = bencode::bytes_from_vec(uid_);
    std::string enc = bencode::encode(bencode::Value(std::move(d)));
    return dht_.put_raw_key(crypto::sha1(keys_.dht_listen_key.data(), keys_.dht_listen_key.size()), str_to_bytes(enc), azdht::FLAG_SINGLE_VALUE, timeout_ms);
}

bencode::Value MsgSyncClient::build_contact_map() const {
    bencode::Dict c;
    c["v"] = bencode::Value(static_cast<int64_t>(dht_.protocol_version()));
    c["p"] = bencode::Value(static_cast<int64_t>(dht_.self_endpoint().port));
    c["a"] = bencode::bytes_from_vec(dht_.self_endpoint().ip_bytes());
    return bencode::Value(std::move(c));
}

bool MsgSyncClient::add_message_locked(ChatMessage msg) {
    std::string dk = msg.dedup_key();
    if (messages_.count(dk)) return false;
    msg.arrival = next_arrival_++;
    messages_[dk] = std::move(msg);
    if (messages_.size() > MAX_MESSAGES) {
        // Evict oldest message by received_ms
        auto oldest = messages_.begin();
        for (auto it = messages_.begin(); it != messages_.end(); ++it) {
            if (it->second.received_ms < oldest->second.received_ms) oldest = it;
        }
        messages_.erase(oldest);
    }
    return true;
}

crypto::BloomFilterAddOnly MsgSyncClient::build_bloom_locked(const crypto::Bytes& salt) const {
    int32_t bits = static_cast<int32_t>(std::max<size_t>(129, messages_.size() * 16 + 1));
    if ((bits & 1) == 0) ++bits;
    crypto::BloomFilterAddOnly bf(bits);
    for (const auto& kv : messages_) {
        auto item = bloom_item_key(salt, kv.second.signature);
        bf.add(item);
    }
    return bf;
}

ChatMessage MsgSyncClient::post_message(const std::string& text,
                                        const std::string& nick_override,
                                        int64_t origin_flag,
                                        bool include_tz) {
    std::lock_guard<std::mutex> lk(mu_);
    bencode::Dict c;
    c["msg"] = bencode::Value(text);
    c["nick"] = bencode::Value(nick_override.empty() ? nick_ : nick_override);
    auto history = ordered_locked();
    if (!history.empty()) {
        c["pre"] = bencode::bytes_from_vec(history.back().conversation_id());
        int64_t next = 1;
        for (auto it = history.rbegin(); it != history.rend(); ++it) {
            if (it->seq > 0 && it->seq <= std::numeric_limits<int64_t>::max() - next) {
                next += it->seq;
                break;
            }
            ++next;
        }
        c["seq"] = bencode::Value(next);
    }
    bencode::Dict f;
    f["o"] = bencode::Value(origin_flag);
    f["s"] = bencode::Value(0);
    f["f"] = bencode::Value(0);
    f["t"] = bencode::Value(0);
    c["f"] = bencode::Value(std::move(f));
    if (include_tz) {
        c["zo"] = bencode::Value(current_tz_offset_sec());
    }

    std::string c_enc = bencode::encode(bencode::Value(std::move(c)));
    if (c_enc.size() > MAX_MESSAGE_SIZE) {
        throw std::runtime_error("msgsync: encoded message content exceeds 600 bytes");
    }

    ChatMessage msg;
    msg.node_uid = uid_;
    msg.msg_id = crypto::random_bytes(8);
    msg.content = str_to_bytes(c_enc);
    msg.pubkey = kp_.pubkey_uncomp;
    msg.signature = crypto::ecdsa_sha1_sign(kp_, build_sig_input(msg.node_uid, msg.msg_id, msg.content));
    msg.age_secs = 0;
    msg.received_ms = azdht::now_ms();
    msg.decode_content();

    add_message_locked(msg);
    return msg;
}

crypto::Bytes MsgSyncClient::handle_call(const azdht::Endpoint& from,
                                         const crypto::Bytes& /*key*/,
                                         const crypto::Bytes& data) {
    (void)from;
    try {
        crypto::Bytes gs(keys_.general_secret.begin(), keys_.general_secret.end());
        crypto::Bytes plain = crypto::decrypt_frame(gs, data);
        auto req = bencode::decode(bytes_to_str(plain));
        if (!req.is_dict()) return {};
        int64_t type = req.get_int("t").value_or(-1);
        if (type != RT_SYNC_REQUEST) return {};

        auto salt_opt = req.get_bytes("r");
        crypto::Bytes salt = salt_opt ? bencode::vec_from_bytes(*salt_opt) : crypto::Bytes{};
        std::optional<crypto::BloomFilterAddOnly> bf;
        if (const auto* bv = req.get("b"); bv && bv->is_dict()) {
            bf = crypto::BloomFilterAddOnly::from_bencode(*bv);
        }

        bencode::List missing_list;
        int64_t omitted = 0;
        size_t remaining = MAX_MESSAGE_REPLY_SIZE;
        const auto contact = build_contact_map();
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto local = [&](const ChatMessage& m) {
                return m.node_uid == uid_ && m.pubkey == kp_.pubkey_uncomp;
            };
            auto offer = [&](const ChatMessage& m) {
                if (bf && bf->contains(bloom_item_key(salt, m.signature))) return;
                if (m.content.size() > remaining) { ++omitted; return; }
                remaining -= m.content.size();
                auto wire = m.to_bencode();
                if (local(m)) wire["k"] = contact;
                missing_list.push_back(std::move(wire));
            };
            auto history = ordered_locked();
            for (auto it = history.rbegin(); it != history.rend(); ++it)
                if (local(*it)) offer(*it);
            for (const auto& m : history)
                if (!local(m)) offer(m);

        }

        bencode::Dict reply;
        reply["t"] = bencode::Value(RT_SYNC_REPLY);
        reply["s"] = bencode::Value(STATUS_OK);

        if (omitted) reply["x"] = bencode::Value(omitted);
        // Use gzip "z" field when list is large enough
        bencode::Dict inner;
        inner["m"] = bencode::Value(missing_list);
        std::string inner_enc = bencode::encode(bencode::Value(std::move(inner)));
        if (inner_enc.size() > 256) {
            auto gz = crypto::gzip_compress(str_to_bytes(inner_enc));
            reply["z"] = bencode::bytes_from_vec(gz);
            reply["m"] = bencode::Value(bencode::List{});
        } else {
            reply["m"] = bencode::Value(std::move(missing_list));
        }

        bencode::Dict node_info;
        node_info["u"] = bencode::bytes_from_vec(uid_);
        node_info["c"] = build_contact_map();
        reply["n"] = bencode::Value(std::move(node_info));

        std::string rep_enc = bencode::encode(bencode::Value(std::move(reply)));
        return crypto::encrypt_frame(gs, str_to_bytes(rep_enc));
    } catch (...) {
        return {};
    }
}

crypto::Bytes MsgSyncClient::handle_peek(const azdht::Endpoint& /*from*/, const crypto::Bytes& /*key*/) {
    std::lock_guard<std::mutex> lk(mu_);
    bencode::Dict reply;
    reply["t"] = bencode::Value(static_cast<int64_t>(dht_.routing_table_size() + 1));
    reply["l"] = bencode::Value(static_cast<int64_t>(dht_.routing_table_size() + 1));
    reply["e"] = bencode::Value(static_cast<int64_t>(dht_.routing_table_size() + 1));
    reply["m"] = bencode::Value(static_cast<int64_t>(messages_.size()));
    if (!messages_.empty()) {
        const auto& last = messages_.rbegin()->second;
        reply["s"] = bencode::bytes_from_vec(last.signature);
        if (!last.pubkey.empty()) reply["p"] = bencode::bytes_from_vec(last.pubkey);
    }
    std::string enc = bencode::encode(bencode::Value(std::move(reply)));
    return str_to_bytes(enc);
}

std::vector<azdht::Endpoint> MsgSyncClient::discover_peers(int timeout_ms) {
    auto key = crypto::sha1(keys_.dht_listen_key.data(), keys_.dht_listen_key.size());
    std::vector<azdht::Endpoint> peers;
    for (const auto& v : dht_.get_raw_key(key, azdht::FLAG_SINGLE_VALUE, 32, timeout_ms)) {
        peers.push_back(v.originator.addr);
    }
    return peers;
}

size_t MsgSyncClient::sync_with_peer(const azdht::Endpoint& peer, int timeout_ms) {
    crypto::Bytes salt = crypto::random_bytes(8);
    bencode::Dict req;
    req["v"] = bencode::Value(PROTOCOL_VERSION);
    req["t"] = bencode::Value(RT_SYNC_REQUEST);
    req["u"] = bencode::bytes_from_vec(uid_);
    req["q"] = bencode::bytes_from_vec(crypto::random_bytes(6));
    req["r"] = bencode::bytes_from_vec(salt);
    {
        std::lock_guard<std::mutex> lk(mu_);
        req["b"] = build_bloom_locked(salt).to_bencode();
        req["m"] = bencode::Value(static_cast<int64_t>(messages_.size()));
        req["p"] = bencode::Value(int64_t{0});
    }
    req["z"] = build_contact_map();

    crypto::Bytes gs(keys_.general_secret.begin(), keys_.general_secret.end());
    std::string req_enc = bencode::encode(bencode::Value(std::move(req)));
    crypto::Bytes frame = crypto::encrypt_frame(gs, str_to_bytes(req_enc));

    auto key_vec = crypto::random_bytes(20);
    auto resp_opt = dht_.data_call(peer, keys_.dht_listen_key, key_vec, frame, timeout_ms);
    if (!resp_opt || resp_opt->empty()) return 0;

    crypto::Bytes plain = crypto::decrypt_frame(gs, *resp_opt);
    auto rep = bencode::decode(bytes_to_str(plain));
    if (!rep.is_dict() || rep.get_int("t").value_or(-1) != RT_SYNC_REPLY) return 0;

    size_t added = 0;
    auto ingest_list = [&](const bencode::List& list) {
        std::lock_guard<std::mutex> lk(mu_);
        std::map<crypto::Bytes, crypto::Bytes> authors;
        for (const auto& entry : messages_) authors[entry.second.node_uid] = entry.second.pubkey;
        for (auto item : list) {
            if (!item.is_dict()) continue;
            if (!item.get("p")) {
                auto uid = item.get_bytes("u");
                if (!uid) continue;
                auto author = authors.find(bencode::vec_from_bytes(*uid));
                if (author == authors.end()) continue;
                item["p"] = bencode::bytes_from_vec(author->second);
            }
            auto msg_opt = ChatMessage::from_bencode(item, true);
            if (!msg_opt || msg_opt->pubkey.empty()) continue;
            authors[msg_opt->node_uid] = msg_opt->pubkey;
            if (add_message_locked(std::move(*msg_opt))) {
                ++added;
            }
        }
    };

    if (const auto* m = rep.get("m"); m && m->is_list()) {
        ingest_list(m->as_list());
    }
    if (auto z = rep.get_bytes("z"); z && !z->empty()) {
        try {
            auto ungz = crypto::gzip_decompress(bencode::vec_from_bytes(*z));
            auto inner = bencode::decode(bytes_to_str(ungz));
            if (const auto* m = inner.get("m"); m && m->is_list()) {
                ingest_list(m->as_list());
            }
        } catch (...) {
            // Ignore malformed gzip blob
        }
    }
    return added;
}

std::optional<PeekResult> MsgSyncClient::peek_peer(const azdht::Endpoint& peer, int timeout_ms) {
    crypto::Bytes pk_vec(keys_.peek_xfer_key.begin(), keys_.peek_xfer_key.end());
    auto resp = dht_.data_read(peer, keys_.peek_xfer_key, pk_vec, timeout_ms);
    if (!resp || resp->empty()) return std::nullopt;
    try {
        auto d = bencode::decode(bytes_to_str(*resp));
        if (!d.is_dict()) return std::nullopt;
        PeekResult pr;
        pr.total_nodes = d.get_int("t").value_or(0);
        pr.live_nodes = d.get_int("l").value_or(0);
        pr.estimated_nodes = d.get_int("e").value_or(0);
        pr.msg_count = d.get_int("m").value_or(0);
        return pr;
    } catch (...) {
        return std::nullopt;
    }
}

std::vector<ChatMessage> MsgSyncClient::messages() const {
    std::lock_guard<std::mutex> lk(mu_);
    return ordered_locked();
}

crypto::Bytes ChatMessage::conversation_id() const {
    if (signature.size() < 12) return msg_id;
    return {signature.begin(), signature.begin() + 12};
}

std::vector<ChatMessage> MsgSyncClient::ordered_locked() const {
    std::vector<ChatMessage> items;
    for (const auto& kv : messages_) items.push_back(kv.second);
    std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) {
        return a.arrival < b.arrival;
    });
    return conversation_order(std::move(items));
}

std::vector<ChatMessage> conversation_order(std::vector<ChatMessage> items) {
    using List = std::vector<size_t>;
    const auto n = items.size();
    std::map<crypto::Bytes, size_t> ids;
    std::vector<List> children(n);
    std::vector<bool> linked(n), seen(n), timed(n);
    for (size_t i = 0; i < n; ++i) {
        ids[items[i].conversation_id()] = i;
        ids[items[i].msg_id] = i;
    }
    for (size_t i = 0; i < n; ++i) {
        const auto& pre = items[i].previous;
        timed[i] = pre.empty() && items[i].seq == 0;
        auto p = ids.find(pre);
        if (!pre.empty() && p != ids.end()) {
            linked[i] = true;
            children[p->second].push_back(i);
        }
    }
    auto before = [&](size_t i, size_t j) {
        const auto& a = items[i];
        const auto& b = items[j];
        if (!timed[i] && !timed[j] && a.seq != b.seq) return a.seq < b.seq;
        if (a.received_ms != b.received_ms) return a.received_ms < b.received_ms;
        return i < j;
    };
    // Compare only branch heads, so a child cannot precede its parent.
    auto merge = [&](const List& a, const List& b) {
        List result;
        size_t i = 0, j = 0;
        while (i < a.size() && j < b.size())
            result.push_back(before(a[i], b[j]) ? a[i++] : b[j++]);
        result.insert(result.end(), a.begin() + i, a.end());
        result.insert(result.end(), b.begin() + j, b.end());
        return result;
    };
    std::function<List(size_t)> branch = [&](size_t i) {
        seen[i] = true;
        List tail;
        for (auto child : children[i]) tail = merge(tail, branch(child));
        tail.insert(tail.begin(), i);
        return tail;
    };
    List roots, numbered, plain;
    for (size_t i = 0; i < n; ++i)
        if (!linked[i] && !children[i].empty()) roots = merge(roots, branch(i));
    for (size_t i = 0; i < n; ++i)
        if (!seen[i]) (timed[i] ? plain : numbered).push_back(i);
    std::sort(numbered.begin(), numbered.end(), before);
    std::sort(plain.begin(), plain.end(), before);
    std::vector<ChatMessage> out;
    for (auto i : merge(merge(roots, numbered), plain)) out.push_back(std::move(items[i]));
    return out;
}

size_t MsgSyncClient::message_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return messages_.size();
}

} // namespace biglybt::msgsync
