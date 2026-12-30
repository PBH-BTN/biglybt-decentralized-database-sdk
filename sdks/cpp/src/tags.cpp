#include "biglybt/tags.hpp"

#include "biglybt/bencode.hpp"
#include "biglybt/ddb.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <random>
#include <set>

namespace biglybt::tags {

namespace {

std::string to_lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string truncate_tag(std::string s) {
    if (s.size() > MAX_TAG_LENGTH) s.resize(MAX_TAG_LENGTH);
    return s;
}

} // namespace

std::string assoc_raw_key(const crypto::Hash20& infohash) {
    return "az:rcm:assoc:" + crypto::hex_encode(infohash, true);
}

bool is_synthetic_tag(const std::string& tag) {
    return tag.size() >= 2 && tag.front() == '_' && tag.back() == '_';
}

std::vector<std::string> filter_user_tags(const std::vector<std::string>& tag_list, size_t max_count) {
    std::vector<std::string> out;
    std::set<std::string> seen;
    for (const auto& t : tag_list) {
        if (t.empty() || is_synthetic_tag(t)) continue;
        if (seen.insert(t).second) {
            out.push_back(t);
            if (out.size() >= max_count) break;
        }
    }
    return out;
}

crypto::Bytes encode_tag_blob(std::vector<std::string> tag_list, bool shuffle) {
    for (auto& t : tag_list) t = to_lower_ascii(truncate_tag(std::move(t)));
    if (shuffle && tag_list.size() > 1) {
        std::random_device rd;
        std::mt19937 g(rd());
        std::shuffle(tag_list.begin(), tag_list.end(), g);
    }

    crypto::Bytes out;
    for (const auto& t : tag_list) {
        if (t.empty()) continue;
        size_t rem = MAX_TAGS_TOTAL_LENGTH - out.size();
        if (rem < t.size() + 1) break;
        out.push_back(static_cast<uint8_t>(t.size()));
        out.insert(out.end(), t.begin(), t.end());
    }
    return out;
}

std::vector<std::string> decode_tag_blob(const crypto::Bytes& blob) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < blob.size()) {
        uint8_t len = blob[pos++];
        if (len > MAX_TAG_LENGTH) break;
        if (pos + len > blob.size()) break;
        out.emplace_back(reinterpret_cast<const char*>(blob.data() + pos), len);
        pos += len;
    }
    return out;
}

std::string AssocRecord::encode(bool shuffle_tags) const {
    bencode::Dict d;
    std::string t_trunc = title.size() > MAX_TITLE_LENGTH ? title.substr(0, MAX_TITLE_LENGTH) : title;
    d["d"] = bencode::Value(t_trunc);
    int64_t r = rand_id < 0 ? (-rand_id % 1000) : (rand_id % 1000);
    d["r"] = bencode::Value(r);

    if (hash.has_value()) {
        d["h"] = bencode::Value(std::string(reinterpret_cast<const char*>(hash->data()), 20));
    } else if (tracker.has_value()) {
        d["t"] = bencode::Value(*tracker);
    }

    if (!source_tags.empty()) {
        auto blob = encode_tag_blob(source_tags, shuffle_tags);
        if (!blob.empty()) {
            d["m"] = bencode::bytes_from_vec(blob);
            if (bucket >= 0) d["b"] = bencode::Value(bucket % 100);
        }
    }
    if (!target_tags.empty()) {
        auto blob = encode_tag_blob(target_tags, shuffle_tags);
        if (!blob.empty()) d["g"] = bencode::bytes_from_vec(blob);
    }
    if (networks != NET_PUBLIC) d["o"] = bencode::Value(static_cast<int64_t>(networks));
    if (pub_hours > 0) d["p"] = bencode::Value(pub_hours);
    if (seeds > 0) d["z"] = bencode::Value(seeds);
    if (leechers > 0) d["l"] = bencode::Value(leechers);
    if (seeds > 0 || leechers > 0) d["v"] = bencode::Value(1);
    if (size_bytes != 0) d["s"] = bencode::Value(size_bytes);
    return bencode::encode(bencode::Value(std::move(d)));
}

std::optional<AssocRecord> AssocRecord::decode(const std::string& bencoded) {
    try {
        auto v = bencode::decode(bencoded);
        if (!v.is_dict()) return std::nullopt;
        auto d_opt = v.get_bytes("d");
        auto r_opt = v.get_int("r");
        if (!d_opt || !r_opt) return std::nullopt;

        AssocRecord rec;
        rec.title = *d_opt;
        rec.rand_id = *r_opt;
        if (auto h = v.get_bytes("h"); h && h->size() == 20) {
            crypto::Hash20 h20{};
            std::memcpy(h20.data(), h->data(), 20);
            rec.hash = h20;
        }
        if (auto tr = v.get_bytes("t")) rec.tracker = *tr;
        if (auto m = v.get_bytes("m")) rec.source_tags = decode_tag_blob(bencode::vec_from_bytes(*m));
        if (auto g = v.get_bytes("g")) rec.target_tags = decode_tag_blob(bencode::vec_from_bytes(*g));
        if (auto b = v.get_int("b")) rec.bucket = *b;
        rec.networks = static_cast<uint8_t>(v.get_int("o").value_or(NET_PUBLIC) & 0xFF);
        rec.seeds = v.get_int("z").value_or(0);
        rec.leechers = v.get_int("l").value_or(0);
        rec.size_bytes = v.get_int("s").value_or(0);
        rec.pub_hours = v.get_int("p").value_or(0);
        return rec;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<AssocRecord> AssocRecord::decode(const crypto::Bytes& bytes) {
    return decode(std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}

size_t put(azdht::AzDhtNode& node, const crypto::Hash20& infohash, const AssocRecord& rec, int timeout_ms) {
    std::string raw_key = assoc_raw_key(infohash);
    std::string enc = rec.encode(true);
    return ddb::put(node, raw_key, enc, azdht::FLAG_ANON, timeout_ms);
}

std::vector<AssocRecord> get(azdht::AzDhtNode& node, const crypto::Hash20& infohash, int timeout_ms) {
    std::string raw_key = assoc_raw_key(infohash);
    auto tvs = ddb::get(node, raw_key, azdht::FLAG_SINGLE_VALUE, 30, timeout_ms);
    std::vector<AssocRecord> out;
    std::set<std::string> seen;
    for (const auto& tv : tvs) {
        if (auto rec = AssocRecord::decode(tv.value)) {
            if (seen.insert(rec->dedup_key()).second) {
                out.push_back(std::move(*rec));
            }
        }
    }
    return out;
}

} // namespace biglybt::tags
