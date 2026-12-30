#pragma once

#include "biglybt/azdht.hpp"
#include "biglybt/crypto.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace biglybt::tags {

constexpr size_t MAX_TITLE_LENGTH = 80;
constexpr size_t MAX_TAG_LENGTH = 20;
constexpr size_t MAX_TAGS_TOTAL_LENGTH = 64;
constexpr size_t MAX_SWARM_TAGS = 16;

constexpr uint8_t NET_PUBLIC = 0x01;
constexpr uint8_t NET_I2P    = 0x02;
constexpr uint8_t NET_TOR    = 0x04;

struct AssocRecord {
    std::string title;                  // "d" (max 80 chars)
    int64_t rand_id = 0;                // "r" (0..999)
    std::optional<crypto::Hash20> hash; // "h" (20B)
    std::optional<std::string> tracker; // "t" (XOR "h")
    std::vector<std::string> source_tags; // "m"
    std::vector<std::string> target_tags; // "g"
    int64_t bucket = -1;                // "b" (with "m")
    uint8_t networks = NET_PUBLIC;      // "o"
    int64_t seeds = 0;                  // "z"
    int64_t leechers = 0;               // "l"
    int64_t size_bytes = 0;             // "s"
    int64_t pub_hours = 0;              // "p"

    std::string dedup_key() const { return title + " % " + std::to_string(rand_id); }
    std::string encode(bool shuffle_tags = true) const;
    static std::optional<AssocRecord> decode(const crypto::Bytes& bytes);
    static std::optional<AssocRecord> decode(const std::string& bencoded);
};

// "az:rcm:assoc:" + UPPER_HEX(infohash) (53 bytes raw key)
std::string assoc_raw_key(const crypto::Hash20& infohash);

// Binary tag list codec: (uint8(L_i) || utf8_bytes_i)*
crypto::Bytes encode_tag_blob(std::vector<std::string> tag_list, bool shuffle = true);
std::vector<std::string> decode_tag_blob(const crypto::Bytes& blob);
bool is_synthetic_tag(const std::string& tag);
std::vector<std::string> filter_user_tags(const std::vector<std::string>& tags, size_t max_count = MAX_SWARM_TAGS);

// DDB operations
size_t put(azdht::AzDhtNode& node, const crypto::Hash20& infohash, const AssocRecord& rec, int timeout_ms = 2500);
std::vector<AssocRecord> get(azdht::AzDhtNode& node, const crypto::Hash20& infohash, int timeout_ms = 2500);

} // namespace biglybt::tags
