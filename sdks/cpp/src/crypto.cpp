#include "biglybt/crypto.hpp"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>

namespace biglybt::crypto {

namespace {

// Exact prime192v2 parameters from bep_biglybt_msgsync.rst (BiglyBT X962NamedCurves.java)
constexpr const char* kPrime192v2_P  = "fffffffffffffffffffffffffffffffeffffffffffffffff";
constexpr const char* kPrime192v2_A  = "fffffffffffffffffffffffffffffffefffffffffffffffc";
constexpr const char* kPrime192v2_B  = "cc22d6dfb95c6b25e49c0d6364a4e5980c393aa21668d953";
constexpr const char* kPrime192v2_Gx = "eea2bae7e1497842f2de7769cfe9c989c072ad696f48034a";
constexpr const char* kPrime192v2_Gy = "6574d11d69b6ec7a672bb82a083df2f2b0847de970b2de15";
constexpr const char* kPrime192v2_N  = "fffffffffffffffffffffffe5fb1a724dc80418648d8dd31";

constexpr uint8_t kGeneralSecretRand[16] = {
    0x77, 0x9a, 0xb8, 0xfd, 0xe4, 0x40, 0x93, 0x8d,
    0x58, 0xad, 0xf5, 0xd4, 0xa1, 0x1b, 0xe1, 0xa8
};

struct BNDeleter { void operator()(BIGNUM* p) const { BN_free(p); } };
struct BNXDeleter { void operator()(BN_CTX* p) const { BN_CTX_free(p); } };
struct ECGroupDeleter { void operator()(EC_GROUP* p) const { EC_GROUP_free(p); } };
struct ECPointDeleter { void operator()(EC_POINT* p) const { EC_POINT_free(p); } };
struct ECKeyDeleter { void operator()(EC_KEY* p) const { EC_KEY_free(p); } };
struct ECSigDeleter { void operator()(ECDSA_SIG* p) const { ECDSA_SIG_free(p); } };
struct EVPCtxDeleter { void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); } };

using BNPtr = std::unique_ptr<BIGNUM, BNDeleter>;
using BNXPtr = std::unique_ptr<BN_CTX, BNXDeleter>;
using ECGroupPtr = std::unique_ptr<EC_GROUP, ECGroupDeleter>;
using ECPointPtr = std::unique_ptr<EC_POINT, ECPointDeleter>;
using ECKeyPtr = std::unique_ptr<EC_KEY, ECKeyDeleter>;
using ECSigPtr = std::unique_ptr<ECDSA_SIG, ECSigDeleter>;
using EVPCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EVPCtxDeleter>;

ECGroupPtr make_prime192v2_group() {
    BNXPtr ctx(BN_CTX_new());
    BIGNUM* p_raw = nullptr;
    BIGNUM* a_raw = nullptr;
    BIGNUM* b_raw = nullptr;
    BIGNUM* gx_raw = nullptr;
    BIGNUM* gy_raw = nullptr;
    BIGNUM* n_raw = nullptr;
    BN_hex2bn(&p_raw, kPrime192v2_P);
    BN_hex2bn(&a_raw, kPrime192v2_A);
    BN_hex2bn(&b_raw, kPrime192v2_B);
    BN_hex2bn(&gx_raw, kPrime192v2_Gx);
    BN_hex2bn(&gy_raw, kPrime192v2_Gy);
    BN_hex2bn(&n_raw, kPrime192v2_N);
    BNPtr p(p_raw), a(a_raw), b(b_raw), gx(gx_raw), gy(gy_raw), n(n_raw);
    BNPtr h(BN_new());
    BN_set_word(h.get(), 1);

    ECGroupPtr group(EC_GROUP_new_curve_GFp(p.get(), a.get(), b.get(), ctx.get()));
    if (!group) throw std::runtime_error("crypto: EC_GROUP_new_curve_GFp failed");

    ECPointPtr G(EC_POINT_new(group.get()));
    if (!G || !EC_POINT_set_affine_coordinates(group.get(), G.get(), gx.get(), gy.get(), ctx.get())) {
        throw std::runtime_error("crypto: failed to set prime192v2 generator coords");
    }
    if (!EC_GROUP_set_generator(group.get(), G.get(), n.get(), h.get())) {
        throw std::runtime_error("crypto: EC_GROUP_set_generator failed");
    }
    return group;
}

int32_t c_rem_abs(int32_t h, int32_t m) {
    int32_t r = h % m; // C++ % preserves dividend sign, matching Java
    int64_t ar = r < 0 ? -static_cast<int64_t>(r) : static_cast<int64_t>(r);
    return static_cast<int32_t>(ar);
}

} // namespace

Hash20 sha1(const uint8_t* data, size_t len) {
    Hash20 out{};
    unsigned int out_len = 0;
    EVP_Digest(data, len, out.data(), &out_len, EVP_sha1(), nullptr);
    return out;
}

Hash20 sha1(const Bytes& data) { return sha1(data.data(), data.size()); }
Hash20 sha1(std::string_view data) {
    return sha1(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

Hash16 md5(const uint8_t* data, size_t len) {
    Hash16 out{};
    unsigned int out_len = 0;
    EVP_Digest(data, len, out.data(), &out_len, EVP_md5(), nullptr);
    return out;
}

Hash16 md5(const Bytes& data) { return md5(data.data(), data.size()); }
Hash16 md5(std::string_view data) {
    return md5(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

std::string hex_encode(const uint8_t* data, size_t len, bool upper) {
    static constexpr char kLo[] = "0123456789abcdef";
    static constexpr char kHi[] = "0123456789ABCDEF";
    const char* lut = upper ? kHi : kLo;
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = lut[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = lut[data[i] & 0x0F];
    }
    return out;
}

std::string hex_encode(const Bytes& data, bool upper) {
    return hex_encode(data.data(), data.size(), upper);
}

Bytes hex_decode(std::string_view hex) {
    if (hex.size() % 2 != 0) throw std::runtime_error("crypto: odd hex length");
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + c - 'a');
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + c - 'A');
        throw std::runtime_error("crypto: invalid hex character");
    };
    Bytes out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((nib(hex[i * 2]) << 4) | nib(hex[i * 2 + 1]));
    }
    return out;
}

Bytes random_bytes(size_t n) {
    Bytes out(n);
    if (n > 0 && RAND_bytes(out.data(), static_cast<int>(n)) != 1) {
        throw std::runtime_error("crypto: RAND_bytes failed");
    }
    return out;
}

Bytes aes_cbc_encrypt(const Bytes& key, const Bytes& iv, const Bytes& plaintext) {
    const EVP_CIPHER* cipher = nullptr;
    if (key.size() == 16) cipher = EVP_aes_128_cbc();
    else if (key.size() == 24) cipher = EVP_aes_192_cbc();
    else throw std::runtime_error("crypto: AES key must be 16 or 24 bytes");
    if (iv.size() != 16) throw std::runtime_error("crypto: AES IV must be 16 bytes");

    EVPCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key.data(), iv.data()) != 1) {
        throw std::runtime_error("crypto: EVP_EncryptInit_ex failed");
    }
    Bytes out(plaintext.size() + 32);
    int len1 = 0, len2 = 0;
    if (EVP_EncryptUpdate(ctx.get(), out.data(), &len1, plaintext.data(),
                          static_cast<int>(plaintext.size())) != 1) {
        throw std::runtime_error("crypto: EVP_EncryptUpdate failed");
    }
    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + len1, &len2) != 1) {
        throw std::runtime_error("crypto: EVP_EncryptFinal_ex failed");
    }
    out.resize(static_cast<size_t>(len1 + len2));
    return out;
}

Bytes aes_cbc_decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext) {
    const EVP_CIPHER* cipher = nullptr;
    if (key.size() == 16) cipher = EVP_aes_128_cbc();
    else if (key.size() == 24) cipher = EVP_aes_192_cbc();
    else throw std::runtime_error("crypto: AES key must be 16 or 24 bytes");
    if (iv.size() != 16) throw std::runtime_error("crypto: AES IV must be 16 bytes");

    EVPCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx || EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, key.data(), iv.data()) != 1) {
        throw std::runtime_error("crypto: EVP_DecryptInit_ex failed");
    }
    Bytes out(ciphertext.size() + 32);
    int len1 = 0, len2 = 0;
    if (EVP_DecryptUpdate(ctx.get(), out.data(), &len1, ciphertext.data(),
                          static_cast<int>(ciphertext.size())) != 1) {
        throw std::runtime_error("crypto: EVP_DecryptUpdate failed");
    }
    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + len1, &len2) != 1) {
        throw std::runtime_error("crypto: EVP_DecryptFinal_ex failed (bad key or padding)");
    }
    out.resize(static_cast<size_t>(len1 + len2));
    return out;
}

Bytes encrypt_frame(const Bytes& key, const Bytes& plaintext) {
    Bytes iv = random_bytes(16);
    Bytes ct = aes_cbc_encrypt(key, iv, plaintext);
    Bytes out;
    out.reserve(16 + ct.size());
    out.insert(out.end(), iv.begin(), iv.end());
    out.insert(out.end(), ct.begin(), ct.end());
    return out;
}

Bytes decrypt_frame(const Bytes& key, const Bytes& frame) {
    if (frame.size() < 16) throw std::runtime_error("crypto: encrypted frame shorter than 16B IV");
    Bytes iv(frame.begin(), frame.begin() + 16);
    Bytes ct(frame.begin() + 16, frame.end());
    return aes_cbc_decrypt(key, iv, ct);
}

Bytes fix_secret(const Bytes& secret) {
    constexpr size_t kAesBytes = 24;
    if (secret.size() == kAesBytes) return secret;
    if (secret.size() < kAesBytes) {
        Bytes out = secret;
        out.resize(kAesBytes, 0);
        return out;
    }
    return Bytes(secret.end() - kAesBytes, secret.end());
}

ECKeyPair ECKeyPair::generate() {
    auto group = make_prime192v2_group();
    BNXPtr ctx(BN_CTX_new());
    ECKeyPtr key(EC_KEY_new());
    if (!key || EC_KEY_set_group(key.get(), group.get()) != 1 || EC_KEY_generate_key(key.get()) != 1) {
        throw std::runtime_error("crypto: prime192v2 key generation failed");
    }

    ECKeyPair kp;
    kp.priv_scalar.resize(24, 0);
    const BIGNUM* priv = EC_KEY_get0_private_key(key.get());
    BN_bn2binpad(priv, kp.priv_scalar.data(), 24);

    const EC_POINT* pub = EC_KEY_get0_public_key(key.get());
    kp.pubkey_uncomp.resize(49, 0);
    size_t written = EC_POINT_point2oct(group.get(), pub, POINT_CONVERSION_UNCOMPRESSED,
                                        kp.pubkey_uncomp.data(), 49, ctx.get());
    if (written != 49) {
        throw std::runtime_error("crypto: prime192v2 pubkey serialization did not produce 49 bytes");
    }
    return kp;
}

Bytes ecdsa_sha1_sign(const ECKeyPair& kp, const Bytes& message) {
    if (kp.priv_scalar.size() != 24) throw std::runtime_error("crypto: invalid private scalar size");
    auto group = make_prime192v2_group();
    ECKeyPtr key(EC_KEY_new());
    if (!key || EC_KEY_set_group(key.get(), group.get()) != 1) {
        throw std::runtime_error("crypto: EC_KEY_set_group failed");
    }
    BNPtr priv(BN_bin2bn(kp.priv_scalar.data(), static_cast<int>(kp.priv_scalar.size()), nullptr));
    if (!priv || EC_KEY_set_private_key(key.get(), priv.get()) != 1) {
        throw std::runtime_error("crypto: EC_KEY_set_private_key failed");
    }
    Hash20 digest = sha1(message);
    ECSigPtr sig(ECDSA_do_sign(digest.data(), static_cast<int>(digest.size()), key.get()));
    if (!sig) throw std::runtime_error("crypto: ECDSA_do_sign failed");

    int der_len = i2d_ECDSA_SIG(sig.get(), nullptr);
    if (der_len <= 0) throw std::runtime_error("crypto: i2d_ECDSA_SIG length failed");
    Bytes der(static_cast<size_t>(der_len));
    unsigned char* p = der.data();
    i2d_ECDSA_SIG(sig.get(), &p);
    return der;
}

bool ecdsa_sha1_verify(const Bytes& pubkey_uncomp_49b, const Bytes& message, const Bytes& der_sig) {
    if (pubkey_uncomp_49b.size() != 49 || pubkey_uncomp_49b[0] != 0x04) return false;
    if (der_sig.empty()) return false;
    auto group = make_prime192v2_group();
    BNXPtr ctx(BN_CTX_new());
    ECPointPtr pub(EC_POINT_new(group.get()));
    if (!pub || EC_POINT_oct2point(group.get(), pub.get(), pubkey_uncomp_49b.data(),
                                   pubkey_uncomp_49b.size(), ctx.get()) != 1) {
        return false;
    }
    ECKeyPtr key(EC_KEY_new());
    if (!key || EC_KEY_set_group(key.get(), group.get()) != 1 ||
        EC_KEY_set_public_key(key.get(), pub.get()) != 1) {
        return false;
    }
    const unsigned char* p = der_sig.data();
    ECSigPtr sig(d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der_sig.size())));
    if (!sig) return false;
    Hash20 digest = sha1(message);
    return ECDSA_do_verify(digest.data(), static_cast<int>(digest.size()), sig.get(), key.get()) == 1;
}

bool verify_prime192v2_params() {
    auto group = make_prime192v2_group();
    BNXPtr ctx(BN_CTX_new());
    const EC_POINT* G = EC_GROUP_get0_generator(group.get());
    const BIGNUM* n = EC_GROUP_get0_order(group.get());
    if (EC_POINT_is_on_curve(group.get(), G, ctx.get()) != 1) return false;
    ECPointPtr R(EC_POINT_new(group.get()));
    if (EC_POINT_mul(group.get(), R.get(), n, nullptr, nullptr, ctx.get()) != 1) return false;
    return EC_POINT_is_at_infinity(group.get(), R.get()) == 1;
}

// BloomFilterAddOnly
BloomFilterAddOnly::BloomFilterAddOnly(int32_t max_bits) : max_bits_(max_bits) {
    if (max_bits_ < 65) max_bits_ = 65;
    if ((max_bits_ & 1) == 0) ++max_bits_;
    map_.assign(static_cast<size_t>((max_bits_ + 7) / 8), 0);
}

int32_t BloomFilterAddOnly::hash_base(const uint8_t* data, size_t len) {
    uint32_t res = 0x51f7ac81u;
    for (size_t i = 0; i < len; ++i) {
        res = res * 191u + static_cast<uint32_t>(data[i]);
    }
    return static_cast<int32_t>(res);
}

std::array<int32_t, 5> BloomFilterAddOnly::compute_hashes(const uint8_t* data, size_t len) {
    uint32_t v = static_cast<uint32_t>(hash_base(data, len));
    return {
        static_cast<int32_t>(v),
        static_cast<int32_t>(v * v),
        static_cast<int32_t>(v * 2u + 51u),
        static_cast<int32_t>(v * 3u + 145u),
        static_cast<int32_t>(v * 5u + 216u),
    };
}

void BloomFilterAddOnly::set_bit(int32_t idx) {
    size_t byte_i = static_cast<size_t>(idx / 8);
    int bit_i = idx % 8;
    if (byte_i < map_.size()) {
        map_[byte_i] |= static_cast<uint8_t>(1u << bit_i);
    }
}

bool BloomFilterAddOnly::get_bit(int32_t idx) const {
    size_t byte_i = static_cast<size_t>(idx / 8);
    int bit_i = idx % 8;
    if (byte_i >= map_.size()) return false;
    return ((map_[byte_i] >> bit_i) & 0x01) != 0;
}

void BloomFilterAddOnly::add(const uint8_t* data, size_t len) {
    auto hashes = compute_hashes(data, len);
    for (int32_t h : hashes) {
        set_bit(c_rem_abs(h, max_bits_));
    }
    ++count_;
}

bool BloomFilterAddOnly::contains(const uint8_t* data, size_t len) const {
    auto hashes = compute_hashes(data, len);
    for (int32_t h : hashes) {
        if (!get_bit(c_rem_abs(h, max_bits_))) return false;
    }
    return true;
}

bencode::Value BloomFilterAddOnly::to_bencode() const {
    bencode::Dict d;
    d["_impl"] = bencode::Value(".BloomFilterAddOnly");
    d["_max"] = bencode::Value(static_cast<int64_t>(max_bits_));
    d["_count"] = bencode::Value(static_cast<int64_t>(count_));
    d["map"] = bencode::bytes_from_vec(map_);
    return bencode::Value(std::move(d));
}

BloomFilterAddOnly BloomFilterAddOnly::from_bencode(const bencode::Value& v) {
    if (!v.is_dict()) throw std::runtime_error("bloom: expected dict");
    auto max_opt = v.get_int("_max");
    auto map_opt = v.get_bytes("map");
    if (!max_opt || !map_opt) throw std::runtime_error("bloom: missing _max or map");
    BloomFilterAddOnly bf(static_cast<int32_t>(*max_opt));
    bf.max_bits_ = static_cast<int32_t>(*max_opt);
    bf.count_ = static_cast<int32_t>(v.get_int("_count").value_or(0));
    bf.map_ = bencode::vec_from_bytes(*map_opt);
    return bf;
}

// Gzip
Bytes gzip_compress(const Bytes& data) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        throw std::runtime_error("gzip: deflateInit2 failed");
    }
    zs.next_in = const_cast<Bytef*>(data.data());
    zs.avail_in = static_cast<uInt>(data.size());

    Bytes out;
    uint8_t buf[4096];
    int ret;
    do {
        zs.next_out = buf;
        zs.avail_out = sizeof(buf);
        ret = deflate(&zs, Z_FINISH);
        if (out.size() < zs.total_out) {
            out.insert(out.end(), buf, buf + (zs.total_out - out.size()));
        }
    } while (ret == Z_OK);
    deflateEnd(&zs);
    if (ret != Z_STREAM_END) throw std::runtime_error("gzip: deflate failed");
    return out;
}

Bytes gzip_decompress(const Bytes& data) {
    z_stream zs{};
    if (inflateInit2(&zs, 15 + 16) != Z_OK) {
        throw std::runtime_error("gzip: inflateInit2 failed");
    }
    zs.next_in = const_cast<Bytef*>(data.data());
    zs.avail_in = static_cast<uInt>(data.size());

    Bytes out;
    uint8_t buf[4096];
    int ret;
    do {
        zs.next_out = buf;
        zs.avail_out = sizeof(buf);
        ret = inflate(&zs, 0);
        if (out.size() < zs.total_out) {
            out.insert(out.end(), buf, buf + (zs.total_out - out.size()));
        }
    } while (ret == Z_OK);
    inflateEnd(&zs);
    if (ret != Z_STREAM_END) throw std::runtime_error("gzip: inflate failed");
    return out;
}

Hash20 msgsync_handler_base_key() {
    return sha1("com.vuze.plugins.azmsgsync.MsgSyncHandler");
}

ChannelKeys derive_channel_keys(const Bytes& user_key) {
    ChannelKeys out{};
    Hash20 h_user = sha1(user_key);
    Hash20 base = msgsync_handler_base_key();
    for (size_t i = 0; i < 20; ++i) {
        out.dht_listen_key[i] = h_user[i] ^ base[i];
    }
    out.dht_call_key = out.dht_listen_key;
    out.peek_xfer_key = out.dht_listen_key;
    out.peek_xfer_key[1] ^= 0x01;

    uint8_t gs[16];
    std::memcpy(gs, kGeneralSecretRand, 16);
    for (size_t i = 0; i < user_key.size(); ++i) {
        gs[i % 16] ^= user_key[i];
    }
    Hash20 gs_hash = sha1(gs, 16);
    std::memcpy(out.general_secret.data(), gs_hash.data(), 16);
    return out;
}

ChannelKeys derive_channel_keys(std::string_view user_key) {
    return derive_channel_keys(Bytes(reinterpret_cast<const uint8_t*>(user_key.data()),
                                     reinterpret_cast<const uint8_t*>(user_key.data()) + user_key.size()));
}

} // namespace biglybt::crypto
