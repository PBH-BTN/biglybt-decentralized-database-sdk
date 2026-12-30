#pragma once

#include "biglybt/azdht.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace biglybt::ddb {

// DDB hashes arbitrary raw key bytes with SHA-1 to derive the 20-byte DHT key.
crypto::Hash20 hash_key(const crypto::Bytes& raw_key);
crypto::Hash20 hash_key(std::string_view raw_key);

// High-level DDB put/get over AzDhtNode
size_t put(azdht::AzDhtNode& node, const crypto::Bytes& raw_key, const crypto::Bytes& value,
           uint16_t flags = azdht::FLAG_SINGLE_VALUE, int timeout_ms = 2500);
size_t put(azdht::AzDhtNode& node, std::string_view key, std::string_view value,
           uint16_t flags = azdht::FLAG_SINGLE_VALUE, int timeout_ms = 2500);

std::vector<azdht::TransportValue> get(azdht::AzDhtNode& node, const crypto::Bytes& raw_key,
                                       uint16_t flags = azdht::FLAG_SINGLE_VALUE,
                                       uint8_t max_values = 32, int timeout_ms = 2500);
std::vector<azdht::TransportValue> get(azdht::AzDhtNode& node, std::string_view key,
                                       uint16_t flags = azdht::FLAG_SINGLE_VALUE,
                                       uint8_t max_values = 32, int timeout_ms = 2500);

} // namespace biglybt::ddb
