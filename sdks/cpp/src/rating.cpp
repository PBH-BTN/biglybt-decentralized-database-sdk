#include "biglybt/rating.hpp"

#include "biglybt/bencode.hpp"
#include "biglybt/ddb.hpp"

#include <cmath>
#include <cstring>
#include <stdexcept>

namespace biglybt::rating {

crypto::Bytes rating_raw_key(const crypto::Hash20& infohash) {
    static constexpr const char* kSuffix = ".rating";
    crypto::Bytes out;
    out.reserve(27);
    out.insert(out.end(), infohash.begin(), infohash.end());
    out.insert(out.end(), kSuffix, kSuffix + 7);
    return out;
}

std::string RatingRecord::encode() const {
    if (score <= 0 || score > MAX_SCORE) {
        throw std::runtime_error("rating: score must be in range 1..5");
    }
    bencode::Dict d;
    d["s"] = bencode::Value(static_cast<int64_t>(score));
    d["c"] = bencode::Value(comment);
    // BEP rule: "n" MUST be empty when "c" is empty
    d["n"] = bencode::Value(comment.empty() ? std::string{} : nick);
    std::string enc = bencode::encode(bencode::Value(std::move(d)));
    if (enc.size() > MAX_VALUE_BYTES) {
        throw std::runtime_error("rating: encoded value exceeds 509 bytes");
    }
    return enc;
}

std::optional<RatingRecord> RatingRecord::decode(const std::string& bencoded) {
    try {
        auto v = bencode::decode(bencoded);
        if (!v.is_dict()) return std::nullopt;
        auto s = v.get_int("s");
        if (!s || *s <= 0 || *s > MAX_SCORE) return std::nullopt;
        RatingRecord r;
        r.score = static_cast<int>(*s);
        r.comment = v.get_bytes("c").value_or("");
        r.nick = v.get_bytes("n").value_or("");
        if (r.nick.empty()) r.nick = "Anonymous";
        return r;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<RatingRecord> RatingRecord::decode(const crypto::Bytes& bytes) {
    return decode(std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}

size_t put(azdht::AzDhtNode& node, const crypto::Hash20& infohash, const RatingRecord& rec, int timeout_ms) {
    std::string enc = rec.encode();
    crypto::Bytes raw_val(reinterpret_cast<const uint8_t*>(enc.data()),
                          reinterpret_cast<const uint8_t*>(enc.data()) + enc.size());
    return ddb::put(node, rating_raw_key(infohash), raw_val, azdht::FLAG_ANON, timeout_ms);
}

std::vector<RatingRecord> get(azdht::AzDhtNode& node, const crypto::Hash20& infohash, int timeout_ms) {
    auto tvs = ddb::get(node, rating_raw_key(infohash), azdht::FLAG_SINGLE_VALUE, 32, timeout_ms);
    std::vector<RatingRecord> out;
    for (const auto& tv : tvs) {
        if (auto r = RatingRecord::decode(tv.value)) {
            out.push_back(std::move(*r));
        }
    }
    return out;
}

Aggregate aggregate(const std::vector<RatingRecord>& recs) {
    Aggregate agg;
    double sum = 0.0;
    for (const auto& r : recs) {
        if (r.score <= 0 || r.score > MAX_SCORE) continue;
        sum += r.score;
        ++agg.count;
    }
    if (agg.count > 0) {
        double mean = sum / static_cast<double>(agg.count);
        // Truncate (do NOT round) to 1 decimal place
        agg.mean_truncated = std::floor(mean * 10.0 + 1e-9) / 10.0;
    }
    return agg;
}

} // namespace biglybt::rating
