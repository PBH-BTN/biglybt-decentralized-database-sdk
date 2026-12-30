#pragma once

#include "biglybt/bencode.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace biglybt::crypto {

using Bytes = std::vector<uint8_t>;
using Hash20 = std::array<uint8_t, 20>;
using Hash16 = std::array<uint8_t, 16>;

// Hashing
Hash20 sha1(const uint8_t* data, size_t len);
Hash20 sha1(const Bytes& data);
Hash20 sha1(std::string_view data);

Hash16 md5(const uint8_t* data, size_t len);
Hash16 md5(const Bytes& data);
Hash16 md5(std::string_view data);

// Hex helpers
std::string hex_encode(const uint8_t* data, size_t len, bool upper = false);
std::string hex_encode(const Bytes& data, bool upper = false);
template <size_t N>
inline std::string hex_encode(const std::array<uint8_t, N>& arr, bool upper = false) {
    return hex_encode(arr.data(), arr.size(), upper);
}
Bytes hex_decode(std::string_view hex);

// Random bytes
Bytes random_bytes(size_t n);

// AES-CBC with PKCS#7/PKCS#5 padding (supports 16-byte AES-128 and 24-byte AES-192)
Bytes aes_cbc_encrypt(const Bytes& key, const Bytes& iv, const Bytes& plaintext);
Bytes aes_cbc_decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext);

// Framing: IV(16B) || AES-CBC-PKCS7(key, IV, plaintext)
Bytes encrypt_frame(const Bytes& key, const Bytes& plaintext);
Bytes decrypt_frame(const Bytes& key, const Bytes& frame);

// fixSecret for AES-192-CBC (24 bytes)
Bytes fix_secret(const Bytes& secret);

// prime192v2 ECDSA-SHA1
struct ECKeyPair {
    Bytes priv_scalar;   // 24 bytes big-endian
    Bytes pubkey_uncomp; // 49 bytes: 0x04 || X(24B) || Y(24B)

    static ECKeyPair generate();
};

Bytes ecdsa_sha1_sign(const ECKeyPair& kp, const Bytes& message);
bool ecdsa_sha1_verify(const Bytes& pubkey_uncomp_49b, const Bytes& message, const Bytes& der_sig);

// Verify custom prime192v2 group order (n * G = O)
bool verify_prime192v2_params();

// BloomFilterAddOnly (exact signed int32 wrapping arithmetic matching Java)
class BloomFilterAddOnly {
public:
    explicit BloomFilterAddOnly(int32_t max_bits = 129);

    void add(const uint8_t* data, size_t len);
    void add(const Bytes& data) { add(data.data(), data.size()); }
    void add(std::string_view data) {
        add(reinterpret_cast<const uint8_t*>(data.data()), data.size());
    }

    bool contains(const uint8_t* data, size_t len) const;
    bool contains(const Bytes& data) const { return contains(data.data(), data.size()); }
    bool contains(std::string_view data) const {
        return contains(reinterpret_cast<const uint8_t*>(data.data()), data.size());
    }

    int32_t max_bits() const { return max_bits_; }
    int32_t count() const { return count_; }
    const Bytes& map() const { return map_; }

    bencode::Value to_bencode() const;
    static BloomFilterAddOnly from_bencode(const bencode::Value& v);

    static int32_t hash_base(const uint8_t* data, size_t len);
    static std::array<int32_t, 5> compute_hashes(const uint8_t* data, size_t len);

private:
    int32_t max_bits_;
    int32_t count_ = 0;
    Bytes map_;

    void set_bit(int32_t idx);
    bool get_bit(int32_t idx) const;
};

// Gzip (zlib)
Bytes gzip_compress(const Bytes& data);
Bytes gzip_decompress(const Bytes& data);

// BiglyBT msgsync channel key derivation
struct ChannelKeys {
    Hash20 dht_listen_key;
    Hash20 dht_call_key;
    Hash20 peek_xfer_key;
    Hash16 general_secret;
};

ChannelKeys derive_channel_keys(std::string_view user_key);
ChannelKeys derive_channel_keys(const Bytes& user_key);

// HANDLER_BASE_KEY_BYTES = SHA1("com.vuze.plugins.azmsgsync.MsgSyncHandler")
Hash20 msgsync_handler_base_key();

} // namespace biglybt::crypto
