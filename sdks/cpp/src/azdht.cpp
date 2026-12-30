#include "biglybt/azdht.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <random>
#include <set>
#include <stdexcept>

namespace biglybt::azdht {

namespace {

int64_t steady_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::string make_data_key(const Endpoint& ep, const crypto::Hash20& xfer, const crypto::Bytes& key) {
    return ep.to_string() + "|" + crypto::hex_encode(xfer) + "|" + crypto::hex_encode(key);
}

std::string resolve_ipv4_or_ip(const std::string& host) {
    struct in_addr a4{};
    if (inet_pton(AF_INET, host.c_str(), &a4) == 1) return host;
    struct in6_addr a6{};
    if (inet_pton(AF_INET6, host.c_str(), &a6) == 1) return host;

    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
        char buf[INET_ADDRSTRLEN] = {};
        auto* sin = reinterpret_cast<struct sockaddr_in*>(res->ai_addr);
        inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
        freeaddrinfo(res);
        return std::string(buf);
    }
    if (res) freeaddrinfo(res);
    return host;
}

} // namespace

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

int64_t make_connection_id() {
    auto rb = crypto::random_bytes(8);
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | rb[i];
    v |= 0x8000000000000000ULL;
    return static_cast<int64_t>(v);
}

// Endpoint
std::vector<uint8_t> Endpoint::ip_bytes() const {
    if (is_ipv6()) {
        std::vector<uint8_t> out(16, 0);
        inet_pton(AF_INET6, ip.c_str(), out.data());
        return out;
    }
    std::vector<uint8_t> out(4, 0);
    if (ip.empty()) return out;
    inet_pton(AF_INET, ip.c_str(), out.data());
    return out;
}

Endpoint Endpoint::parse(const std::string& host_port) {
    Endpoint ep;
    if (!host_port.empty() && host_port.front() == '[') {
        auto close = host_port.find(']');
        if (close == std::string::npos || close + 2 >= host_port.size() || host_port[close + 1] != ':') {
            throw std::runtime_error("invalid IPv6 endpoint: " + host_port);
        }
        ep.ip = host_port.substr(1, close - 1);
        ep.port = static_cast<uint16_t>(std::stoi(host_port.substr(close + 2)));
        return ep;
    }
    auto colon = host_port.rfind(':');
    if (colon == std::string::npos) {
        throw std::runtime_error("invalid endpoint (expected host:port): " + host_port);
    }
    std::string host = host_port.substr(0, colon);
    ep.ip = resolve_ipv4_or_ip(host);
    ep.port = static_cast<uint16_t>(std::stoi(host_port.substr(colon + 1)));
    return ep;
}

// ByteWriter
void ByteWriter::u8(uint8_t v) { buf_.push_back(v); }
void ByteWriter::u16(uint16_t v) {
    buf_.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf_.push_back(static_cast<uint8_t>(v & 0xFF));
}
void ByteWriter::i32(int32_t v) {
    uint32_t u = static_cast<uint32_t>(v);
    buf_.push_back(static_cast<uint8_t>((u >> 24) & 0xFF));
    buf_.push_back(static_cast<uint8_t>((u >> 16) & 0xFF));
    buf_.push_back(static_cast<uint8_t>((u >> 8) & 0xFF));
    buf_.push_back(static_cast<uint8_t>(u & 0xFF));
}
void ByteWriter::i64(int64_t v) {
    uint64_t u = static_cast<uint64_t>(v);
    for (int i = 7; i >= 0; --i) {
        buf_.push_back(static_cast<uint8_t>((u >> (i * 8)) & 0xFF));
    }
}
void ByteWriter::raw(const uint8_t* p, size_t n) { buf_.insert(buf_.end(), p, p + n); }

void ByteWriter::length(size_t len, size_t max_len) {
    if (max_len < 256) u8(static_cast<uint8_t>(len));
    else if (max_len < 65536) u16(static_cast<uint16_t>(len));
    else i32(static_cast<int32_t>(len));
}

void ByteWriter::byte_array(const crypto::Bytes& b, size_t max_len) {
    size_t n = std::min(b.size(), max_len);
    length(n, max_len);
    raw(b.data(), n);
}

void ByteWriter::address(const Endpoint& ep) {
    if (ep.ip.empty()) {
        static constexpr uint8_t kNull[7] = {0x04, 0, 0, 0, 0, 0, 0};
        raw(kNull, 7);
        return;
    }
    auto ipb = ep.ip_bytes();
    byte_array(ipb, 16);
    u16(ep.port);
}

void ByteWriter::contact(const Contact& c) {
    u8(c.contact_type);
    u8(c.protocol_version);
    address(c.addr);
}

void ByteWriter::contacts(const std::vector<Contact>& cs) {
    length(cs.size(), 65535);
    for (const auto& c : cs) contact(c);
}

void ByteWriter::transport_value(const TransportValue& v, uint8_t proto, int64_t skew_ms) {
    i32(proto >= 11 ? v.version : 0);
    i64(v.creation_time_ms + skew_ms);
    byte_array(v.value, MAX_VALUE_SIZE);
    contact(v.originator);
    u8(v.flags);
    if (proto >= 23) u8(v.life_hours);
    if (proto >= 24) u8(v.replication_control);
}

void ByteWriter::transport_values(const std::vector<TransportValue>& vs, uint8_t proto, int64_t skew_ms) {
    length(vs.size(), 65535);
    for (const auto& v : vs) transport_value(v, proto, skew_ms);
}

void ByteWriter::empty_vivaldi() {
    u8(0); // 0 entries (valid when proto >= 51)
}

void ByteWriter::skipped_upload_stats() {
    u8(0xFF);
}

// ByteReader
uint8_t ByteReader::u8() {
    if (remaining() < 1) throw std::runtime_error("azdht: truncated u8");
    return data_[pos_++];
}
uint16_t ByteReader::u16() {
    if (remaining() < 2) throw std::runtime_error("azdht: truncated u16");
    uint16_t v = static_cast<uint16_t>((data_[pos_] << 8) | data_[pos_ + 1]);
    pos_ += 2;
    return v;
}
int32_t ByteReader::i32() {
    if (remaining() < 4) throw std::runtime_error("azdht: truncated i32");
    uint32_t v = (static_cast<uint32_t>(data_[pos_]) << 24) |
                 (static_cast<uint32_t>(data_[pos_ + 1]) << 16) |
                 (static_cast<uint32_t>(data_[pos_ + 2]) << 8) |
                 static_cast<uint32_t>(data_[pos_ + 3]);
    pos_ += 4;
    return static_cast<int32_t>(v);
}
int64_t ByteReader::i64() {
    if (remaining() < 8) throw std::runtime_error("azdht: truncated i64");
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | data_[pos_ + i];
    pos_ += 8;
    return static_cast<int64_t>(v);
}
crypto::Bytes ByteReader::raw(size_t n) {
    if (remaining() < n) throw std::runtime_error("azdht: truncated raw bytes");
    crypto::Bytes out(data_ + pos_, data_ + pos_ + n);
    pos_ += n;
    return out;
}
size_t ByteReader::length(size_t max_len) {
    if (max_len < 256) return u8();
    if (max_len < 65536) return u16();
    return static_cast<size_t>(static_cast<uint32_t>(i32()));
}
crypto::Bytes ByteReader::byte_array(size_t max_len) {
    size_t n = length(max_len);
    if (n > max_len) throw std::runtime_error("azdht: byte_array exceeds max_len");
    return raw(n);
}
Endpoint ByteReader::address() {
    auto ipb = byte_array(16);
    uint16_t port = u16();
    Endpoint ep;
    ep.port = port;
    char buf[INET6_ADDRSTRLEN] = {};
    if (ipb.size() == 4) {
        inet_ntop(AF_INET, ipb.data(), buf, sizeof(buf));
        ep.ip = buf;
    } else if (ipb.size() == 16) {
        inet_ntop(AF_INET6, ipb.data(), buf, sizeof(buf));
        ep.ip = buf;
    }
    return ep;
}
Contact ByteReader::contact() {
    Contact c;
    c.contact_type = u8();
    c.protocol_version = u8();
    c.addr = address();
    c.node_id = compute_node_id(c.addr, c.protocol_version);
    c.last_seen_ms = now_ms();
    return c;
}
std::vector<Contact> ByteReader::contacts() {
    size_t n = length(65535);
    std::vector<Contact> out;
    out.reserve(std::min<size_t>(n, 64));
    for (size_t i = 0; i < n; ++i) out.push_back(contact());
    return out;
}
TransportValue ByteReader::transport_value(uint8_t proto, int64_t skew_ms) {
    TransportValue tv;
    tv.version = i32();
    tv.creation_time_ms = i64() + skew_ms;
    tv.value = byte_array(MAX_VALUE_SIZE);
    tv.originator = contact();
    tv.flags = u8();
    if (proto >= 23) tv.life_hours = u8();
    if (proto >= 24) tv.replication_control = u8();
    return tv;
}
std::vector<TransportValue> ByteReader::transport_values(uint8_t proto, int64_t skew_ms) {
    size_t n = length(65535);
    std::vector<TransportValue> out;
    out.reserve(std::min<size_t>(n, 64));
    for (size_t i = 0; i < n; ++i) out.push_back(transport_value(proto, skew_ms));
    return out;
}
void ByteReader::skip_vivaldi() {
    uint8_t n = u8();
    for (uint8_t i = 0; i < n; ++i) {
        (void)u8(); // pos_type
        uint8_t sz = u8();
        (void)raw(sz);
    }
}
void ByteReader::skip_alt_contacts() {
    uint8_t n = u8();
    for (uint8_t i = 0; i < n; ++i) {
        (void)u8();  // network_type
        (void)u8();  // version
        (void)i16(); // age
        (void)byte_array(65535);
    }
}
void ByteReader::skip_upload_stats() {
    if (remaining() == 0) return;
    uint8_t ver = u8();
    if (ver == 0xFF) return;
    if (ver == 0x02) {
        (void)raw(8); // total_recv + total_sent float32
        for (int s = 0; s < 2; ++s) {
            uint8_t cnt = u8();
            (void)raw(static_cast<size_t>(cnt) * 6);
        }
    }
}

// Headers
void RequestHeader::encode(ByteWriter& w) const {
    w.i64(connection_id);
    w.i32(action);
    w.i32(transaction_id);
    w.u8(protocol_version);
    if (protocol_version >= 14) w.u8(vendor_id);
    if (protocol_version >= 9) {
        w.i32(network);
        w.u8(originator_version);
    }
    w.address(originator_address);
    w.i32(originator_instance_id);
    w.i64(originator_time_ms);
    if (protocol_version >= 51) w.u8(flags);
    if (protocol_version >= 53) w.u8(flags2);
}

RequestHeader RequestHeader::decode(ByteReader& r) {
    RequestHeader h;
    h.connection_id = r.i64();
    h.action = r.i32();
    h.transaction_id = r.i32();
    h.protocol_version = r.u8();
    if (h.protocol_version >= 14) h.vendor_id = r.u8();
    if (h.protocol_version >= 9) {
        h.network = r.i32();
        h.originator_version = r.u8();
    }
    h.originator_address = r.address();
    h.originator_instance_id = r.i32();
    h.originator_time_ms = r.i64();
    if (h.protocol_version >= 51) h.flags = r.u8();
    if (h.protocol_version >= 53) h.flags2 = r.u8();
    return h;
}

void ReplyHeader::encode(ByteWriter& w) const {
    w.i32(action);
    w.i32(transaction_id);
    w.i64(connection_id);
    w.u8(protocol_version);
    if (protocol_version >= 14) w.u8(vendor_id);
    if (protocol_version >= 9) w.i32(network);
    w.i32(target_instance_id);
    if (protocol_version >= 51) w.u8(flags);
    if (protocol_version >= 53) w.u8(flags2);
    if (protocol_version >= 54) w.u16(processing_time_ms);
}

ReplyHeader ReplyHeader::decode(ByteReader& r) {
    ReplyHeader h;
    h.action = r.i32();
    h.transaction_id = r.i32();
    h.connection_id = r.i64();
    h.protocol_version = r.u8();
    if (h.protocol_version >= 14) h.vendor_id = r.u8();
    if (h.protocol_version >= 9) h.network = r.i32();
    h.target_instance_id = r.i32();
    if (h.protocol_version >= 51) h.flags = r.u8();
    if (h.protocol_version >= 53) h.flags2 = r.u8();
    if (h.protocol_version >= 54) h.processing_time_ms = r.u16();
    return h;
}

// Node ID computation (exact DHTUDPUtils.getNodeID)
crypto::Hash20 compute_node_id(const Endpoint& ep, uint8_t proto) {
    std::string key;
    if (ep.ip == "dht6.biglybt.com") {
        key = "IPv6SeedHack";
    } else if (proto >= 50 && !ep.is_ipv6()) {
        auto b = ep.ip_bytes();
        if (b.size() == 4) {
            constexpr int64_t K2 = 2500, K3 = 50, K4 = 5;
            int64_t result = ep.port % K4;
            result = ((static_cast<int64_t>(b[3]) << 8) | result) % K3;
            result = ((static_cast<int64_t>(b[2]) << 16) | result) % K2;
            result = ((static_cast<int64_t>(b[1]) << 24) | result);
            result = ((static_cast<int64_t>(b[0]) << 32) | result);
            key = std::to_string(result);
        } else {
            key = ep.ip + ":" + std::to_string(ep.port);
        }
    } else if ((proto >= 50 && ep.is_ipv6()) || proto >= 33) {
        key = ep.ip + ":" + std::to_string(ep.port % 8);
    } else if (proto >= 32) {
        key = ep.ip + ":" + std::to_string(ep.port % 1999);
    } else {
        key = ep.ip + ":" + std::to_string(ep.port);
    }
    return crypto::sha1(key);
}

crypto::Hash20 xor_distance(const crypto::Hash20& a, const crypto::Hash20& b) {
    crypto::Hash20 d{};
    for (size_t i = 0; i < 20; ++i) d[i] = a[i] ^ b[i];
    return d;
}

bool distance_less(const crypto::Hash20& a, const crypto::Hash20& b) {
    return std::memcmp(a.data(), b.data(), 20) < 0;
}

// DhtDb
uint8_t DhtDb::store(const crypto::Hash20& key, const TransportValue& tv) {
    std::lock_guard<std::mutex> lk(mu_);
    auto& entry = entries_[key];

    // Replace existing value from same originator
    bool replaced = false;
    for (auto& existing : entry.values) {
        if (existing.originator.addr == tv.originator.addr) {
            entry.total_size -= existing.value.size();
            existing = tv;
            entry.total_size += tv.value.size();
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        entry.values.push_back(tv);
        entry.total_size += tv.value.size();
    }

    if (entry.diversification == DT_NONE) {
        if (entry.total_size > DIV_SIZE_LIMIT || entry.values.size() > DIV_ENTRIES_LIMIT) {
            entry.diversification = DT_SIZE;
        }
    }
    return entry.diversification;
}

std::pair<uint8_t, std::vector<TransportValue>> DhtDb::get(const crypto::Hash20& key, uint8_t max_values) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = entries_.find(key);
    if (it == entries_.end()) return {DT_NONE, {}};
    const auto& entry = it->second;
    std::vector<TransportValue> out;
    size_t limit = max_values == 0 ? entry.values.size() : std::min<size_t>(max_values, entry.values.size());
    out.assign(entry.values.begin(), entry.values.begin() + static_cast<ptrdiff_t>(limit));
    return {entry.diversification, out};
}

size_t DhtDb::key_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return entries_.size();
}

size_t DhtDb::value_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    size_t total = 0;
    for (const auto& kv : entries_) total += kv.second.values.size();
    return total;
}

// AzDhtNode
AzDhtNode::AzDhtNode(uint16_t port, int32_t network, const std::string& bind_ip)
    : req_port_(port),
      network_(network),
      proto_(network == NW_BIGLYBT_MAIN ? PROTOCOL_VERSION_BIGLYBT : PROTOCOL_VERSION_AZ_MAIN),
      bind_ip_(bind_ip) {
    auto inst = crypto::random_bytes(4);
    instance_id_ = static_cast<int32_t>((uint32_t(inst[0]) << 24) | (uint32_t(inst[1]) << 16) |
                                        (uint32_t(inst[2]) << 8) | uint32_t(inst[3]));
    auto sk = crypto::random_bytes(16);
    std::memcpy(spoof_key_.data(), sk.data(), 16);
}

AzDhtNode::~AzDhtNode() { stop(); }

void AzDhtNode::start() {
    if (running_.load()) return;

    sock_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock_ < 0) throw std::runtime_error("azdht: failed to create UDP socket");

    int reuse = 1;
    setsockopt(sock_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(req_port_);
    if (inet_pton(AF_INET, bind_ip_.c_str(), &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = INADDR_ANY;
    }

    if (::bind(sock_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(sock_);
        sock_ = -1;
        throw std::runtime_error("azdht: failed to bind UDP port " + std::to_string(req_port_));
    }

    socklen_t len = sizeof(addr);
    if (::getsockname(sock_, reinterpret_cast<struct sockaddr*>(&addr), &len) == 0) {
        bound_port_ = ntohs(addr.sin_port);
    } else {
        bound_port_ = req_port_;
    }

    self_ep_.ip = (bind_ip_ == "0.0.0.0" || bind_ip_.empty()) ? "127.0.0.1" : bind_ip_;
    self_ep_.port = bound_port_;
    node_id_ = compute_node_id(self_ep_, proto_);

    running_.store(true);
    recv_thread_ = std::thread([this]() { recv_loop(); });
}

void AzDhtNode::stop() {
    if (!running_.exchange(false)) return;
    if (sock_ >= 0) {
        ::shutdown(sock_, SHUT_RDWR);
        ::close(sock_);
        sock_ = -1;
    }
    if (recv_thread_.joinable()) recv_thread_.join();
}

int32_t AzDhtNode::next_tx_id() {
    return tx_counter_.fetch_add(17) & 0x7FFFFFFF;
}

int32_t AzDhtNode::compute_random_id(const Endpoint& ep) const {
    auto ipb = ep.ip_bytes();
    crypto::Hash16 data_in = spoof_key_;
    size_t n = std::min<size_t>(ipb.size(), 16);
    for (size_t i = 0; i < n; ++i) data_in[i] ^= ipb[i];
    auto out = crypto::md5(data_in.data(), data_in.size());
    return static_cast<int32_t>((uint32_t(out[0]) << 24) | (uint32_t(out[1]) << 16) |
                                (uint32_t(out[2]) << 8) | uint32_t(out[3]));
}

bool AzDhtNode::verify_random_id(const Endpoint& ep, int32_t token) const {
    return compute_random_id(ep) == token;
}

void AzDhtNode::add_contact(const Contact& c) {
    if (c.addr.ip.empty() || c.addr.port == 0) return;
    // Loopback test nodes can share an ID (the port contributes only port % 5).
    if (c.addr == self_ep_ || (c.node_id == node_id_ && c.addr.ip != "127.0.0.1")) return;
    Contact cc = c;
    if (cc.node_id == crypto::Hash20{}) {
        cc.node_id = compute_node_id(cc.addr, cc.protocol_version);
    }
    cc.last_seen_ms = now_ms();
    std::lock_guard<std::mutex> lk(contacts_mu_);
    contacts_[cc.node_id] = cc;
}

std::vector<Contact> AzDhtNode::closest_contacts(const crypto::Hash20& target, size_t count) const {
    std::vector<Contact> all;
    {
        std::lock_guard<std::mutex> lk(contacts_mu_);
        all.reserve(contacts_.size());
        for (const auto& kv : contacts_) all.push_back(kv.second);
    }
    std::sort(all.begin(), all.end(), [&](const Contact& a, const Contact& b) {
        return distance_less(xor_distance(a.node_id, target), xor_distance(b.node_id, target));
    });
    if (all.size() > count) all.resize(count);
    return all;
}

size_t AzDhtNode::routing_table_size() const {
    std::lock_guard<std::mutex> lk(contacts_mu_);
    return contacts_.size();
}

RequestHeader AzDhtNode::make_req_header(int32_t action, int64_t conn_id, int32_t tx_id) {
    RequestHeader h;
    h.connection_id = conn_id != 0 ? conn_id : make_connection_id();
    h.action = action;
    h.transaction_id = tx_id != 0 ? tx_id : next_tx_id();
    h.protocol_version = proto_;
    h.vendor_id = VENDOR_ID_AELITIS;
    h.network = network_;
    h.originator_version = proto_;
    h.originator_address = self_ep_;
    h.originator_instance_id = instance_id_;
    h.originator_time_ms = now_ms();
    h.flags = 0x00;
    h.flags2 = 0xFF;
    return h;
}

ReplyHeader AzDhtNode::make_reply_header(int32_t action, const RequestHeader& req, int64_t start_ms) {
    ReplyHeader h;
    h.action = action;
    h.transaction_id = req.transaction_id;
    h.connection_id = req.connection_id;
    h.protocol_version = std::min(proto_, req.protocol_version);
    h.vendor_id = VENDOR_ID_AELITIS;
    h.network = network_;
    h.target_instance_id = instance_id_;
    h.flags = 0x00;
    h.flags2 = 0xFF;
    int64_t elapsed = steady_now_ms() - start_ms;
    h.processing_time_ms = static_cast<uint16_t>(elapsed <= 0 ? 1 : std::min<int64_t>(elapsed, 65535));
    return h;
}

void AzDhtNode::send_raw(const Endpoint& to, const crypto::Bytes& bytes) {
    if (sock_ < 0 || to.ip.empty() || to.port == 0) return;
    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(to.port);
    if (inet_pton(AF_INET, to.ip.c_str(), &dst.sin_addr) != 1) return;
    ::sendto(sock_, bytes.data(), bytes.size(), 0,
             reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
}

void AzDhtNode::recv_loop() {
    uint8_t buf[MAX_PACKET_SIZE];
    while (running_.load()) {
        struct pollfd pfd{};
        pfd.fd = sock_;
        pfd.events = POLLIN;
        int rc = ::poll(&pfd, 1, 100);
        if (rc <= 0) continue;

        struct sockaddr_in src{};
        socklen_t slen = sizeof(src);
        ssize_t n = ::recvfrom(sock_, buf, sizeof(buf), 0,
                               reinterpret_cast<struct sockaddr*>(&src), &slen);
        if (n <= 0) continue;

        char ipbuf[INET_ADDRSTRLEN] = {};
        inet_ntop(AF_INET, &src.sin_addr, ipbuf, sizeof(ipbuf));
        Endpoint from{ipbuf, ntohs(src.sin_port)};
        try {
            handle_packet(buf, static_cast<size_t>(n), from);
        } catch (...) {
            // Drop malformed packets silently
        }
    }
}

void AzDhtNode::handle_packet(const uint8_t* data, size_t len, const Endpoint& from) {
    if (len < 16) return;
    ByteReader peek(data, len);
    int32_t first_i32 = peek.i32();

    // Replies have action (1025..1039) at offset 0.
    // Requests have connection_id (MSB=1, negative signed int64) at offset 0.
    bool is_reply = (first_i32 >= 1025 && first_i32 <= 1039 && first_i32 != ACT_DATA &&
                     first_i32 != ACT_REQUEST_STORE && first_i32 != ACT_REQUEST_FIND_NODE &&
                     first_i32 != ACT_REQUEST_FIND_VALUE && first_i32 != ACT_REQUEST_STATS &&
                     first_i32 != ACT_REQUEST_KEY_BLOCK && first_i32 != ACT_REQUEST_QUERY_STORE);

    if (is_reply) {
        ReplyHeader rh;
        ByteReader r(data, len);
        rh = ReplyHeader::decode(r);
        if (rh.network != network_) return;

        std::shared_ptr<PendingReply> p;
        {
            std::lock_guard<std::mutex> lk(pending_mu_);
            auto it = pending_.find(rh.transaction_id);
            if (it != pending_.end()) {
                p = it->second;
                pending_.erase(it);
            }
        }
        if (p) {
            std::lock_guard<std::mutex> lk(p->mu);
            p->packet.assign(data, data + len);
            p->done = true;
            p->cv.notify_all();
        }
        return;
    }

    // Request (or bidirectional ACT_DATA)
    ByteReader r(data, len);
    RequestHeader req = RequestHeader::decode(r);
    if (req.network != network_) return;

    Contact sender;
    sender.contact_type = 1;
    sender.protocol_version = req.originator_version;
    sender.addr = from;
    sender.node_id = compute_node_id(from, req.originator_version);
    add_contact(sender);

    if (req.action == ACT_DATA) {
        handle_data_packet(req, r, from);
    } else {
        handle_request(req, r, from);
    }
}

void AzDhtNode::handle_request(const RequestHeader& req, ByteReader& r, const Endpoint& from) {
    int64_t start_ms = steady_now_ms();
    uint8_t p = std::min(proto_, req.protocol_version);

    if (req.action == ACT_REQUEST_PING) {
        ByteWriter w;
        make_reply_header(ACT_REPLY_PING, req, start_ms).encode(w);
        if (p >= 10) w.empty_vivaldi();
        if (p >= 52) w.u8(0); // alt_contacts count
        if (network_ == NW_BIGLYBT_MAIN && p >= 55) w.skipped_upload_stats();
        send_raw(from, w.data());
        return;
    }

    if (req.action == ACT_REQUEST_FIND_NODE) {
        crypto::Bytes target_b = r.byte_array(64);
        crypto::Hash20 target{};
        std::memcpy(target.data(), target_b.data(), std::min<size_t>(20, target_b.size()));

        ByteWriter w;
        make_reply_header(ACT_REPLY_FIND_NODE, req, start_ms).encode(w);
        if (p >= 7) w.i32(compute_random_id(from));
        if (p >= 12) w.i32(NODE_STATUS_ROUTABLE);
        if (p >= 13) w.i32(static_cast<int32_t>(routing_table_size() + 1));
        if (p >= 10) w.empty_vivaldi();
        w.contacts(closest_contacts(target, K_DEFAULT));
        send_raw(from, w.data());
        return;
    }

    if (req.action == ACT_REQUEST_FIND_VALUE) {
        crypto::Bytes key_b = r.byte_array(64);
        (void)r.u8(); // flags
        uint8_t max_vals = r.u8();

        crypto::Hash20 key{};
        std::memcpy(key.data(), key_b.data(), std::min<size_t>(20, key_b.size()));
        auto [div_type, vals] = db_.get(key, max_vals);

        ByteWriter w;
        make_reply_header(ACT_REPLY_FIND_VALUE, req, start_ms).encode(w);
        if (p >= 6) w.u8(0); // has_continuation = false
        if (!vals.empty()) {
            w.u8(1); // is_value = true
            if (p >= 6) w.u8(div_type);
            w.transport_values(vals, p, 0);
        } else {
            w.u8(0); // is_value = false
            w.contacts(closest_contacts(key, K_DEFAULT));
            if (p >= 16) w.empty_vivaldi();
        }
        send_raw(from, w.data());
        return;
    }

    if (req.action == ACT_REQUEST_STORE) {
        int32_t token = (p >= 7) ? r.i32() : 0;
        if (p >= 7 && !verify_random_id(from, token)) {
            ByteWriter w;
            make_reply_header(ACT_REPLY_ERROR, req, start_ms).encode(w);
            w.i32(ET_UNKNOWN);
            send_raw(from, w.data());
            return;
        }
        size_t num_keys = r.length(255);
        std::vector<crypto::Bytes> keys;
        for (size_t i = 0; i < num_keys; ++i) keys.push_back(r.byte_array(255));

        size_t num_vs = r.length(255);
        crypto::Bytes div_bytes;
        for (size_t i = 0; i < std::min(num_keys, num_vs); ++i) {
            auto vals = r.transport_values(p, 0);
            crypto::Hash20 key{};
            std::memcpy(key.data(), keys[i].data(), std::min<size_t>(20, keys[i].size()));
            uint8_t dt = DT_NONE;
            for (const auto& tv : vals) {
                TransportValue copy = tv;
                if (copy.originator.addr.ip.empty()) copy.originator.addr = from;
                dt = db_.store(key, copy);
            }
            div_bytes.push_back(dt);
        }

        ByteWriter w;
        make_reply_header(ACT_REPLY_STORE, req, start_ms).encode(w);
        if (p >= 6) w.byte_array(div_bytes, 255);
        if (network_ == NW_BIGLYBT_MAIN && p >= 55) w.skipped_upload_stats();
        send_raw(from, w.data());
        return;
    }
}

void AzDhtNode::handle_data_packet(const RequestHeader& req, ByteReader& r, const Endpoint& from) {
    uint8_t p = std::min(proto_, req.protocol_version);
    uint8_t pt = r.u8();
    crypto::Bytes xfer_b = r.byte_array(64);
    crypto::Bytes key_b = r.byte_array(p >= 24 ? 255 : 64);
    int32_t start_pos = r.i32();
    int32_t length = r.i32();
    int32_t total_len = r.i32();
    crypto::Bytes chunk = r.byte_array(65535);

    if (xfer_b.size() < 20) return;
    crypto::Hash20 xfer_key{};
    std::memcpy(xfer_key.data(), xfer_b.data(), 20);
    if (start_pos < 0 || length < 0 || total_len < 0) return;
    if (static_cast<size_t>(start_pos) + chunk.size() > static_cast<size_t>(total_len)) return;

    std::string dk = make_data_key(from, xfer_key, key_b);

    // PT_WRITE_REPLY acknowledges bytes. A call result is a reverse write.
    if (pt == PT_WRITE_REPLY || total_len > 1024 * 1024) return;
    if (pt == PT_READ_REPLY) {
        std::shared_ptr<PendingData> pd;
        {
            std::lock_guard<std::mutex> lk(data_pending_mu_);
            auto it = data_pending_.find(dk);
            if (it != data_pending_.end()) pd = it->second;
        }
        if (pd) {
            std::lock_guard<std::mutex> lk(pd->mu);
            if (pd->full_data.empty() && total_len > 0) {
                pd->total_length = static_cast<size_t>(total_len);
                pd->full_data.resize(pd->total_length, 0);
            }
            if (pd->total_length != static_cast<size_t>(total_len)) return;
            if (!chunk.empty()) {
                std::memcpy(pd->full_data.data() + start_pos, chunk.data(), chunk.size());
                pd->received += chunk.size();
            }
            if (pd->received >= pd->total_length || total_len == 0) {
                pd->done = true;
                pd->cv.notify_all();
            }
        }
        return;
    }

    // Request chunks (PT_WRITE_REQUEST or PT_READ_REQUEST)
    TransferHandler handler;
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(handlers_mu_);
        auto it = handlers_.find(xfer_key);
        if (it != handlers_.end()) {
            handler = it->second;
            found = true;
        }
    }
    if (!found && pt != PT_WRITE_REQUEST) return;

    if (pt == PT_READ_REQUEST) {
        if (handler.on_read) {
            crypto::Bytes resp = handler.on_read(from, key_b);
            send_data_chunks(from, PT_READ_REPLY, xfer_key, key_b, resp, req.connection_id);
        }
        return;
    }

    if (pt == PT_WRITE_REQUEST) {
        crypto::Bytes full_payload;
        bool ready = false;
        if (total_len == 0 || (start_pos == 0 && chunk.size() == static_cast<size_t>(total_len))) {
            full_payload = std::move(chunk);
            ready = true;
        } else {
            std::lock_guard<std::mutex> lk(data_pending_mu_);
            auto& re = inbound_reassembly_[dk];
            if (re.buf.empty()) {
                re.total_length = static_cast<size_t>(total_len);
                re.buf.resize(re.total_length, 0);
                re.created_ms = now_ms();
            }
            if (re.total_length != static_cast<size_t>(total_len)) return;
            std::memcpy(re.buf.data() + start_pos, chunk.data(), chunk.size());
            re.received += chunk.size();
            if (re.received >= re.total_length) {
                full_payload = std::move(re.buf);
                inbound_reassembly_.erase(dk);
                ready = true;
            }
        }
        if (!ready) return;
        send_data_chunks(from, PT_WRITE_REPLY, xfer_key, key_b, {}, req.connection_id, total_len);
        std::shared_ptr<PendingData> call;
        {
            std::lock_guard<std::mutex> lk(data_pending_mu_);
            auto it = data_pending_.find(dk);
            if (it != data_pending_.end()) call = it->second;
        }
        if (call) {
            std::lock_guard<std::mutex> lk(call->mu);
            call->full_data = std::move(full_payload);
            call->done = true;
            call->cv.notify_all();
            return;
        }
        if (found && handler.on_write) {
            crypto::Bytes resp = handler.on_write(from, key_b, full_payload);
            send_data_chunks(from, PT_WRITE_REQUEST, xfer_key, key_b, resp);
        }
    }
}

void AzDhtNode::send_data_chunks(const Endpoint& to, uint8_t packet_type,
                                 const crypto::Hash20& transfer_key, const crypto::Bytes& key,
                                 const crypto::Bytes& payload, int64_t conn_id, int32_t ack_length) {
    if (!conn_id) conn_id = make_connection_id();
    crypto::Bytes xfer_vec(transfer_key.begin(), transfer_key.end());
    size_t total = payload.size();
    size_t offset = 0;
    do {
        size_t chunk_len = std::min(MAX_DATA_SIZE, total - offset);
        crypto::Bytes chunk(payload.begin() + static_cast<ptrdiff_t>(offset),
                            payload.begin() + static_cast<ptrdiff_t>(offset + chunk_len));
        ByteWriter w;
        make_req_header(ACT_DATA, conn_id).encode(w);
        w.u8(packet_type);
        w.byte_array(xfer_vec, 64);
        w.byte_array(key, proto_ >= 24 ? 255 : 64);
        w.i32(static_cast<int32_t>(offset));
        w.i32(packet_type == PT_WRITE_REPLY ? ack_length : static_cast<int32_t>(chunk_len));
        w.i32(static_cast<int32_t>(total));
        w.byte_array(chunk, 65535);
        send_raw(to, w.data());
        offset += chunk_len;
    } while (offset < total);
}

bool AzDhtNode::ping(const Endpoint& target, int timeout_ms) {
    auto req = make_req_header(ACT_REQUEST_PING);
    auto pr = std::make_shared<PendingReply>();
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_[req.transaction_id] = pr;
    }

    ByteWriter w;
    req.encode(w);
    if (proto_ >= 52) w.u8(0); // alt_req_count
    if (network_ == NW_BIGLYBT_MAIN && proto_ >= 55) w.skipped_upload_stats();
    send_raw(target, w.data());

    std::unique_lock<std::mutex> lk(pr->mu);
    if (!pr->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return pr->done; })) {
        std::lock_guard<std::mutex> plk(pending_mu_);
        pending_.erase(req.transaction_id);
        return false;
    }
    ByteReader r(pr->packet);
    ReplyHeader rh = ReplyHeader::decode(r);
    if (rh.action == ACT_REPLY_ERROR && r.i32() == 1) {
        self_ep_ = r.address();
        node_id_ = compute_node_id(self_ep_, proto_);
        return false;
    }
    if (rh.action != ACT_REPLY_PING) return false;
    Contact c;
    c.protocol_version = rh.protocol_version;
    c.addr = target;
    c.node_id = compute_node_id(target, rh.protocol_version);
    add_contact(c);
    return true;
}

std::vector<Contact> AzDhtNode::find_node(const Endpoint& target, const crypto::Hash20& target_id,
                                          int32_t* out_random_id, int timeout_ms) {
    auto req = make_req_header(ACT_REQUEST_FIND_NODE);
    auto pr = std::make_shared<PendingReply>();
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_[req.transaction_id] = pr;
    }

    ByteWriter w;
    req.encode(w);
    w.byte_array(crypto::Bytes(target_id.begin(), target_id.end()), 64);
    if (proto_ >= 22) {
        w.i32(NODE_STATUS_ROUTABLE);
        w.i32(static_cast<int32_t>(routing_table_size() + 1));
    }
    if (network_ == NW_BIGLYBT_MAIN && proto_ >= 55) w.skipped_upload_stats();
    send_raw(target, w.data());

    std::unique_lock<std::mutex> lk(pr->mu);
    if (!pr->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return pr->done; })) {
        std::lock_guard<std::mutex> plk(pending_mu_);
        pending_.erase(req.transaction_id);
        return {};
    }

    ByteReader r(pr->packet);
    ReplyHeader rh = ReplyHeader::decode(r);
    if (rh.action != ACT_REPLY_FIND_NODE) return {};
    uint8_t p = rh.protocol_version;
    int32_t rid = (p >= 7) ? r.i32() : 0;
    if (out_random_id) *out_random_id = rid;
    if (p >= 12) (void)r.i32(); // node_status
    if (p >= 13) (void)r.i32(); // estimated_dht_size
    if (p >= 10) r.skip_vivaldi();
    auto cs = r.contacts();

    Contact responder;
    responder.protocol_version = p;
    responder.addr = target;
    responder.node_id = compute_node_id(target, p);
    responder.random_id = rid;
    responder.has_random_id = true;
    add_contact(responder);
    for (const auto& c : cs) add_contact(c);
    return cs;
}

FindValueResult AzDhtNode::find_value(const Endpoint& target, const crypto::Hash20& key,
                                      uint8_t flags, uint8_t max_values, int timeout_ms) {
    FindValueResult res;
    auto req = make_req_header(ACT_REQUEST_FIND_VALUE);
    auto pr = std::make_shared<PendingReply>();
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_[req.transaction_id] = pr;
    }

    ByteWriter w;
    req.encode(w);
    w.byte_array(crypto::Bytes(key.begin(), key.end()), 64);
    w.u8(flags);
    w.u8(max_values);
    send_raw(target, w.data());

    std::unique_lock<std::mutex> lk(pr->mu);
    if (!pr->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return pr->done; })) {
        std::lock_guard<std::mutex> plk(pending_mu_);
        pending_.erase(req.transaction_id);
        return res;
    }

    ByteReader r(pr->packet);
    ReplyHeader rh = ReplyHeader::decode(r);
    if (rh.action != ACT_REPLY_FIND_VALUE) return res;
    uint8_t p = rh.protocol_version;
    if (p >= 6) (void)r.u8(); // has_continuation
    bool is_val = (r.u8() != 0);
    if (is_val) {
        res.has_values = true;
        res.diversification_type = (p >= 6) ? r.u8() : DT_NONE;
        res.values = r.transport_values(p, 0);
    } else {
        res.contacts = r.contacts();
        if (p >= 16) r.skip_vivaldi();
        for (const auto& c : res.contacts) add_contact(c);
    }
    return res;
}

std::optional<uint8_t> AzDhtNode::store(const Endpoint& target, const crypto::Hash20& key,
                                        const TransportValue& tv, int32_t random_id, int timeout_ms) {
    auto req = make_req_header(ACT_REQUEST_STORE);
    auto pr = std::make_shared<PendingReply>();
    {
        std::lock_guard<std::mutex> lk(pending_mu_);
        pending_[req.transaction_id] = pr;
    }

    ByteWriter w;
    req.encode(w);
    if (proto_ >= 7) w.i32(random_id);
    w.length(1, 255);
    w.byte_array(crypto::Bytes(key.begin(), key.end()), 255);
    w.length(1, 255);
    w.transport_values({tv}, proto_, 0);
    send_raw(target, w.data());

    std::unique_lock<std::mutex> lk(pr->mu);
    if (!pr->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return pr->done; })) {
        std::lock_guard<std::mutex> plk(pending_mu_);
        pending_.erase(req.transaction_id);
        return std::nullopt;
    }

    ByteReader r(pr->packet);
    ReplyHeader rh = ReplyHeader::decode(r);
    if (rh.action != ACT_REPLY_STORE) return std::nullopt;
    if (rh.protocol_version >= 6) {
        auto div = r.byte_array(255);
        return div.empty() ? DT_NONE : div[0];
    }
    return DT_NONE;
}

std::vector<Contact> AzDhtNode::lookup_nodes(const crypto::Hash20& target, size_t max_rounds, int timeout_ms) {
    std::set<Endpoint> queried;
    for (size_t round = 0; round < max_rounds; ++round) {
        auto cands = closest_contacts(target, 6);
        size_t sent = 0;
        for (const auto& c : cands) {
            if (queried.count(c.addr)) continue;
            queried.insert(c.addr);
            int32_t rid = 0;
            find_node(c.addr, target, &rid, timeout_ms);
            ++sent;
        }
        if (sent == 0) break;
    }
    return closest_contacts(target, K_DEFAULT);
}

size_t AzDhtNode::put_raw_key(const crypto::Hash20& raw_key, const crypto::Bytes& value,
                              uint8_t flags, int timeout_ms) {
    TransportValue tv;
    tv.version = 1;
    tv.creation_time_ms = now_ms();
    tv.value = value;
    tv.originator.contact_type = 1;
    tv.originator.protocol_version = proto_;
    tv.originator.addr = self_ep_;
    tv.flags = flags;
    tv.life_hours = 8;
    tv.replication_control = 0xFF;

    // Also store locally
    db_.store(raw_key, tv);

    auto closest = lookup_nodes(raw_key, 2, timeout_ms);
    size_t stored = 0;
    for (const auto& c : closest) {
        if (c.addr == self_ep_) continue;
        int32_t rid = c.random_id;
        if (!c.has_random_id) {
            find_node(c.addr, raw_key, &rid, timeout_ms);
        }
        if (store(c.addr, raw_key, tv, rid, timeout_ms).has_value()) {
            ++stored;
        }
    }
    return stored;
}

std::vector<TransportValue> AzDhtNode::get_raw_key(const crypto::Hash20& raw_key,
                                                   uint8_t flags, uint8_t max_values,
                                                   int timeout_ms) {
    std::vector<TransportValue> results;
    auto [local_dt, local_vals] = db_.get(raw_key, max_values);
    (void)local_dt;
    results.insert(results.end(), local_vals.begin(), local_vals.end());

    auto closest = closest_contacts(raw_key, 8);
    std::set<Endpoint> queried;
    for (const auto& c : closest) {
        if (c.addr == self_ep_ || queried.count(c.addr)) continue;
        queried.insert(c.addr);
        auto fv = find_value(c.addr, raw_key, flags, max_values, timeout_ms);
        if (fv.has_values) {
            results.insert(results.end(), fv.values.begin(), fv.values.end());
        } else {
            for (const auto& nc : fv.contacts) {
                if (nc.addr == self_ep_ || queried.count(nc.addr)) continue;
                queried.insert(nc.addr);
                auto fv2 = find_value(nc.addr, raw_key, flags, max_values, timeout_ms);
                if (fv2.has_values) {
                    results.insert(results.end(), fv2.values.begin(), fv2.values.end());
                    if (results.size() >= max_values) break;
                }
            }
        }
        if (results.size() >= max_values) break;
    }
    return results;
}

void AzDhtNode::register_transfer_handler(const crypto::Hash20& transfer_key, TransferHandler handler) {
    std::lock_guard<std::mutex> lk(handlers_mu_);
    handlers_[transfer_key] = std::move(handler);
}

void AzDhtNode::unregister_transfer_handler(const crypto::Hash20& transfer_key) {
    std::lock_guard<std::mutex> lk(handlers_mu_);
    handlers_.erase(transfer_key);
}

std::optional<crypto::Bytes> AzDhtNode::data_call(const Endpoint& target,
                                                  const crypto::Hash20& transfer_key,
                                                  const crypto::Bytes& key,
                                                  const crypto::Bytes& payload,
                                                  int timeout_ms) {
    std::string dk = make_data_key(target, transfer_key, key);
    auto pd = std::make_shared<PendingData>();
    {
        std::lock_guard<std::mutex> lk(data_pending_mu_);
        data_pending_[dk] = pd;
    }
    send_data_chunks(target, PT_WRITE_REQUEST, transfer_key, key, payload);

    std::unique_lock<std::mutex> lk(pd->mu);
    bool ok = pd->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return pd->done; });
    {
        std::lock_guard<std::mutex> dlk(data_pending_mu_);
        data_pending_.erase(dk);
    }
    if (!ok) return std::nullopt;
    return pd->full_data;
}

std::optional<crypto::Bytes> AzDhtNode::data_read(const Endpoint& target,
                                                  const crypto::Hash20& transfer_key,
                                                  const crypto::Bytes& key,
                                                  int timeout_ms) {
    std::string dk = make_data_key(target, transfer_key, key);
    auto pd = std::make_shared<PendingData>();
    {
        std::lock_guard<std::mutex> lk(data_pending_mu_);
        data_pending_[dk] = pd;
    }
    send_data_chunks(target, PT_READ_REQUEST, transfer_key, key, {});

    std::unique_lock<std::mutex> lk(pd->mu);
    bool ok = pd->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&] { return pd->done; });
    {
        std::lock_guard<std::mutex> dlk(data_pending_mu_);
        data_pending_.erase(dk);
    }
    if (!ok) return std::nullopt;
    return pd->full_data;
}

bool AzDhtNode::bootstrap(const Endpoint& ep, int timeout_ms) {
    // Public seeds answer FIND_NODE but can ignore PING.
    auto peers = find_node(ep, node_id_, nullptr, timeout_ms);
    if (peers.empty()) return ping(ep, timeout_ms);
    for (size_t i = 0; i < peers.size() && i < 3 && self_ep_.ip == "127.0.0.1" && ep.ip != "127.0.0.1"; ++i) {
        ping(peers[i].addr, std::min(timeout_ms, 1500));
    }
    return true;
}

} // namespace biglybt::azdht
