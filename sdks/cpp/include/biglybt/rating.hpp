#pragma once

#include "biglybt/azdht.hpp"
#include "biglybt/crypto.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace biglybt::rating {

constexpr int MAX_SCORE = 5;
constexpr size_t MAX_VALUE_BYTES = 509;

struct RatingRecord {
    int score = 0;         // 1..5
    std::string nick;      // "" if comment is empty; display default "Anonymous"
    std::string comment;   // optional short comment

    std::string encode() const;
    static std::optional<RatingRecord> decode(const crypto::Bytes& bytes);
    static std::optional<RatingRecord> decode(const std::string& bencoded);
};

// raw_key = infohash[0..19] || ".rating" (27 bytes)
crypto::Bytes rating_raw_key(const crypto::Hash20& infohash);

// Publish a rating to DDB with FLAG_ANON (0x0010)
size_t put(azdht::AzDhtNode& node, const crypto::Hash20& infohash, const RatingRecord& rec, int timeout_ms = 2500);

// Fetch ratings from DDB
std::vector<RatingRecord> get(azdht::AzDhtNode& node, const crypto::Hash20& infohash, int timeout_ms = 2500);

// Aggregate mean score truncated (NOT rounded) to 1 decimal place
struct Aggregate {
    size_t count = 0;
    double mean_truncated = 0.0;
};
Aggregate aggregate(const std::vector<RatingRecord>& recs);

} // namespace biglybt::rating
