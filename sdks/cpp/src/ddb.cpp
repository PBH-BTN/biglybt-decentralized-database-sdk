#include "biglybt/ddb.hpp"

namespace biglybt::ddb {

crypto::Hash20 hash_key(const crypto::Bytes& raw_key) {
    return crypto::sha1(raw_key);
}

crypto::Hash20 hash_key(std::string_view raw_key) {
    return crypto::sha1(raw_key);
}

size_t put(azdht::AzDhtNode& node, const crypto::Bytes& raw_key, const crypto::Bytes& value,
           uint16_t flags, int timeout_ms) {
    return node.put_raw_key(hash_key(raw_key), value, static_cast<uint8_t>(flags & 0xFF), timeout_ms);
}

size_t put(azdht::AzDhtNode& node, std::string_view key, std::string_view value,
           uint16_t flags, int timeout_ms) {
    crypto::Bytes v(reinterpret_cast<const uint8_t*>(value.data()),
                    reinterpret_cast<const uint8_t*>(value.data()) + value.size());
    return node.put_raw_key(hash_key(key), v, static_cast<uint8_t>(flags & 0xFF), timeout_ms);
}

std::vector<azdht::TransportValue> get(azdht::AzDhtNode& node, const crypto::Bytes& raw_key,
                                       uint16_t flags, uint8_t max_values, int timeout_ms) {
    return node.get_raw_key(hash_key(raw_key), static_cast<uint8_t>(flags & 0xFF), max_values, timeout_ms);
}

std::vector<azdht::TransportValue> get(azdht::AzDhtNode& node, std::string_view key,
                                       uint16_t flags, uint8_t max_values, int timeout_ms) {
    return node.get_raw_key(hash_key(key), static_cast<uint8_t>(flags & 0xFF), max_values, timeout_ms);
}

} // namespace biglybt::ddb
