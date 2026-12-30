#pragma once

#include "biglybt/crypto.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace biglybt::azdht {

// Constants
constexpr size_t MAX_PACKET_SIZE = 8192;
constexpr size_t PACKET_MAX_BYTES = 1400;
constexpr size_t MAX_VALUE_SIZE = 512;
constexpr size_t MAX_DATA_SIZE = 1317;
constexpr uint16_t SEED_PORT = 6881;

// Networks
constexpr int32_t NW_MAIN = 0;
constexpr int32_t NW_AZ_MAIN = 0;
constexpr int32_t NW_AZ_CVS = 1;
constexpr int32_t NW_AZ_MAIN_V6 = 3;
constexpr int32_t NW_BIGLYBT_MAIN = 4;

// Protocol versions
constexpr uint8_t PROTOCOL_VERSION_AZ_MAIN = 54;
constexpr uint8_t PROTOCOL_VERSION_BIGLYBT = 55;
constexpr uint8_t PROTOCOL_VERSION_MIN = 51;

// Vendor IDs
constexpr uint8_t VENDOR_ID_AELITIS = 0x00;
constexpr uint8_t VENDOR_ID_SHARENET = 0x01;
constexpr uint8_t VENDOR_ID_NONE = 0xFF;

// Action IDs (1024..1039)
constexpr int32_t ACT_REQUEST_PING        = 1024;
constexpr int32_t ACT_REPLY_PING          = 1025;
constexpr int32_t ACT_REQUEST_STORE       = 1026;
constexpr int32_t ACT_REPLY_STORE         = 1027;
constexpr int32_t ACT_REQUEST_FIND_NODE   = 1028;
constexpr int32_t ACT_REPLY_FIND_NODE     = 1029;
constexpr int32_t ACT_REQUEST_FIND_VALUE  = 1030;
constexpr int32_t ACT_REPLY_FIND_VALUE    = 1031;
constexpr int32_t ACT_REPLY_ERROR         = 1032;
constexpr int32_t ACT_REPLY_STATS         = 1033; // Note: < request!
constexpr int32_t ACT_REQUEST_STATS       = 1034;
constexpr int32_t ACT_DATA                = 1035; // Always uses Request header!
constexpr int32_t ACT_REQUEST_KEY_BLOCK   = 1036;
constexpr int32_t ACT_REPLY_KEY_BLOCK     = 1037;
constexpr int32_t ACT_REQUEST_QUERY_STORE = 1038;
constexpr int32_t ACT_REPLY_QUERY_STORE   = 1039;

// ACT_DATA packet types
constexpr uint8_t PT_READ_REQUEST  = 0x00;
constexpr uint8_t PT_READ_REPLY    = 0x01;
constexpr uint8_t PT_WRITE_REQUEST = 0x02;
constexpr uint8_t PT_WRITE_REPLY   = 0x03;

// Error types
constexpr int32_t ET_UNKNOWN                  = 0;
constexpr int32_t ET_ORIGINATOR_ADDRESS_WRONG = 1;
constexpr int32_t ET_KEY_BLOCKED              = 2;

// Diversification types
constexpr uint8_t DT_NONE      = 1;
constexpr uint8_t DT_FREQUENCY = 2;
constexpr uint8_t DT_SIZE      = 3;

// Value flags
constexpr uint16_t FLAG_NONE         = 0x0000;
constexpr uint16_t FLAG_SINGLE_VALUE = 0x0000;
constexpr uint16_t FLAG_DOWNLOADING  = 0x0001;
constexpr uint16_t FLAG_SEEDING      = 0x0002;
constexpr uint16_t FLAG_MULTI_VALUE  = 0x0004;
constexpr uint16_t FLAG_STATS        = 0x0008;
constexpr uint16_t FLAG_ANON         = 0x0010;
constexpr uint16_t FLAG_PRECIOUS     = 0x0020;
constexpr uint16_t FLAG_BRIDGED      = 0x0040;

// Node status
constexpr int32_t NODE_STATUS_UNKNOWN  = -1;
constexpr int32_t NODE_STATUS_ROUTABLE = 1;

// Kademlia defaults
constexpr size_t K_DEFAULT = 20;
constexpr size_t DIV_WIDTH = 10;

struct Endpoint {
    std::string ip; // IPv4 dotted quad or IPv6
    uint16_t port = 0;

    bool is_ipv6() const { return ip.find(':') != std::string::npos; }
    std::vector<uint8_t> ip_bytes() const;
    std::string to_string() const { return is_ipv6() ? ("[" + ip + "]:" + std::to_string(port)) : (ip + ":" + std::to_string(port)); }
    bool operator==(const Endpoint& o) const { return ip == o.ip && port == o.port; }
    bool operator<(const Endpoint& o) const {
        if (ip != o.ip) return ip < o.ip;
        return port < o.port;
    }

    static Endpoint parse(const std::string& host_port);
};

struct Contact {
    uint8_t contact_type = 1; // CT_UDP = 1
    uint8_t protocol_version = PROTOCOL_VERSION_BIGLYBT;
    Endpoint addr;
    crypto::Hash20 node_id{};
    int32_t random_id = 0;
    bool has_random_id = false;
    int64_t last_seen_ms = 0;
};

struct TransportValue {
    int32_t version = 1;
    int64_t creation_time_ms = 0;
    crypto::Bytes value;
    Contact originator;
    uint8_t flags = 0;
    uint8_t life_hours = 8;
    uint8_t replication_control = 0xFF;
};

// Big-endian binary reader/writer helpers
class ByteWriter {
public:
    void u8(uint8_t v);
    void u16(uint16_t v);
    void i16(int16_t v) { u16(static_cast<uint16_t>(v)); }
    void i32(int32_t v);
    void i64(int64_t v);
    void raw(const uint8_t* p, size_t n);
    void raw(const crypto::Bytes& b) { raw(b.data(), b.size()); }
    void length(size_t len, size_t max_len);
    void byte_array(const crypto::Bytes& b, size_t max_len);
    void address(const Endpoint& ep);
    void contact(const Contact& c);
    void contacts(const std::vector<Contact>& cs);
    void transport_value(const TransportValue& v, uint8_t proto, int64_t skew_ms = 0);
    void transport_values(const std::vector<TransportValue>& vs, uint8_t proto, int64_t skew_ms = 0);
    void empty_vivaldi();
    void skipped_upload_stats();

    const crypto::Bytes& data() const { return buf_; }
    crypto::Bytes& mutable_data() { return buf_; }

private:
    crypto::Bytes buf_;
};

class ByteReader {
public:
    ByteReader(const uint8_t* data, size_t len) : data_(data), len_(len) {}
    explicit ByteReader(const crypto::Bytes& b) : data_(b.data()), len_(b.size()) {}

    size_t remaining() const { return pos_ <= len_ ? (len_ - pos_) : 0; }
    size_t pos() const { return pos_; }

    uint8_t u8();
    uint16_t u16();
    int16_t i16() { return static_cast<int16_t>(u16()); }
    int32_t i32();
    int64_t i64();
    crypto::Bytes raw(size_t n);
    size_t length(size_t max_len);
    crypto::Bytes byte_array(size_t max_len);
    Endpoint address();
    Contact contact();
    std::vector<Contact> contacts();
    TransportValue transport_value(uint8_t proto, int64_t skew_ms = 0);
    std::vector<TransportValue> transport_values(uint8_t proto, int64_t skew_ms = 0);
    void skip_vivaldi();
    void skip_alt_contacts();
    void skip_upload_stats();

private:
    const uint8_t* data_;
    size_t len_;
    size_t pos_ = 0;
};

struct RequestHeader {
    int64_t connection_id = 0;
    int32_t action = 0;
    int32_t transaction_id = 0;
    uint8_t protocol_version = PROTOCOL_VERSION_BIGLYBT;
    uint8_t vendor_id = VENDOR_ID_AELITIS;
    int32_t network = NW_BIGLYBT_MAIN;
    uint8_t originator_version = PROTOCOL_VERSION_BIGLYBT;
    Endpoint originator_address;
    int32_t originator_instance_id = 0;
    int64_t originator_time_ms = 0;
    uint8_t flags = 0x00;
    uint8_t flags2 = 0xFF;

    void encode(ByteWriter& w) const;
    static RequestHeader decode(ByteReader& r);
};

struct ReplyHeader {
    int32_t action = 0;
    int32_t transaction_id = 0;
    int64_t connection_id = 0;
    uint8_t protocol_version = PROTOCOL_VERSION_BIGLYBT;
    uint8_t vendor_id = VENDOR_ID_AELITIS;
    int32_t network = NW_BIGLYBT_MAIN;
    int32_t target_instance_id = 0;
    uint8_t flags = 0x00;
    uint8_t flags2 = 0xFF;
    uint16_t processing_time_ms = 0;

    void encode(ByteWriter& w) const;
    static ReplyHeader decode(ByteReader& r);
};

// Node ID & anti-spoof
crypto::Hash20 compute_node_id(const Endpoint& ep, uint8_t proto = PROTOCOL_VERSION_BIGLYBT);
crypto::Hash20 xor_distance(const crypto::Hash20& a, const crypto::Hash20& b);
bool distance_less(const crypto::Hash20& a, const crypto::Hash20& b);
int64_t now_ms();
int64_t make_connection_id();

// Local DHT database with diversification
class DhtDb {
public:
    struct KeyEntry {
        uint8_t diversification = DT_NONE;
        std::vector<TransportValue> values;
        size_t total_size = 0;
    };

    uint8_t store(const crypto::Hash20& key, const TransportValue& tv);
    std::pair<uint8_t, std::vector<TransportValue>> get(const crypto::Hash20& key, uint8_t max_values = 255) const;
    size_t key_count() const;
    size_t value_count() const;

    static constexpr size_t DIV_SIZE_LIMIT = 32768;
    static constexpr size_t DIV_ENTRIES_LIMIT = 2048;

private:
    mutable std::mutex mu_;
    std::map<crypto::Hash20, KeyEntry> entries_;
};

// Transfer handler registry (ACT_DATA = 1035)
struct TransferHandler {
    // Called on PT_WRITE_REQUEST or PT_READ_REQUEST.
    // Returns response payload bytes (empty if none).
    std::function<crypto::Bytes(const Endpoint& from, const crypto::Bytes& key, const crypto::Bytes& data)> on_write;
    std::function<crypto::Bytes(const Endpoint& from, const crypto::Bytes& key)> on_read;
};

struct FindValueResult {
    bool has_values = false;
    uint8_t diversification_type = DT_NONE;
    std::vector<TransportValue> values;
    std::vector<Contact> contacts;
};

// AzDHT Node (UDP socket + receiver thread + routing table + DhtDb + TransferHandler)
class AzDhtNode {
public:
    AzDhtNode(uint16_t port, int32_t network = NW_BIGLYBT_MAIN, const std::string& bind_ip = "0.0.0.0");
    ~AzDhtNode();

    AzDhtNode(const AzDhtNode&) = delete;
    AzDhtNode& operator=(const AzDhtNode&) = delete;

    void start();
    void stop();

    uint16_t port() const { return bound_port_; }
    int32_t network() const { return network_; }
    uint8_t protocol_version() const { return proto_; }
    const Endpoint& self_endpoint() const { return self_ep_; }
    const crypto::Hash20& node_id() const { return node_id_; }
    DhtDb& db() { return db_; }

    // Routing table
    void add_contact(const Contact& c);
    std::vector<Contact> closest_contacts(const crypto::Hash20& target, size_t count = K_DEFAULT) const;
    size_t routing_table_size() const;

    // Anti-spoof token
    int32_t compute_random_id(const Endpoint& ep) const;
    bool verify_random_id(const Endpoint& ep, int32_t token) const;

    // RPCs
    bool ping(const Endpoint& target, int timeout_ms = 3000);
    std::vector<Contact> find_node(const Endpoint& target, const crypto::Hash20& target_id,
                                   int32_t* out_random_id = nullptr, int timeout_ms = 3000);
    FindValueResult find_value(const Endpoint& target, const crypto::Hash20& key,
                               uint8_t flags = 0, uint8_t max_values = 255, int timeout_ms = 3000);
    std::optional<uint8_t> store(const Endpoint& target, const crypto::Hash20& key,
                                 const TransportValue& tv, int32_t random_id, int timeout_ms = 3000);

    // High-level recursive operations
    std::vector<Contact> lookup_nodes(const crypto::Hash20& target, size_t max_rounds = 3, int timeout_ms = 2000);
    size_t put_raw_key(const crypto::Hash20& raw_key, const crypto::Bytes& value,
                       uint8_t flags = 0, int timeout_ms = 2500);
    std::vector<TransportValue> get_raw_key(const crypto::Hash20& raw_key,
                                            uint8_t flags = 0, uint8_t max_values = 32,
                                            int timeout_ms = 2500);

    // ACT_DATA transfer handlers
    void register_transfer_handler(const crypto::Hash20& transfer_key, TransferHandler handler);
    void unregister_transfer_handler(const crypto::Hash20& transfer_key);

    // Send ACT_DATA call (PT_WRITE_REQUEST -> expects a reverse PT_WRITE_REQUEST)
    std::optional<crypto::Bytes> data_call(const Endpoint& target, const crypto::Hash20& transfer_key,
                                           const crypto::Bytes& key, const crypto::Bytes& payload,
                                           int timeout_ms = 5000);
    // Send ACT_DATA read (PT_READ_REQUEST -> expects PT_READ_REPLY)
    std::optional<crypto::Bytes> data_read(const Endpoint& target, const crypto::Hash20& transfer_key,
                                           const crypto::Bytes& key, int timeout_ms = 5000);

    // Convenience: bootstrap from host:port
    bool bootstrap(const Endpoint& ep, int timeout_ms = 3000);

private:
    struct PendingReply {
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        crypto::Bytes packet;
    };

    struct PendingData {
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        crypto::Bytes full_data;
        size_t total_length = 0;
        size_t received = 0;
    };

    struct InflightReassembly {
        crypto::Bytes buf;
        size_t total_length = 0;
        size_t received = 0;
        int64_t created_ms = 0;
    };

    void recv_loop();
    void handle_packet(const uint8_t* data, size_t len, const Endpoint& from);
    void handle_request(const RequestHeader& hdr, ByteReader& r, const Endpoint& from);
    void handle_data_packet(const RequestHeader& hdr, ByteReader& r, const Endpoint& from);
    void send_raw(const Endpoint& to, const crypto::Bytes& bytes);
    void send_data_chunks(const Endpoint& to, uint8_t packet_type, const crypto::Hash20& transfer_key,
                          const crypto::Bytes& key, const crypto::Bytes& payload, int64_t conn_id = 0, int32_t ack_length = 0);
    int32_t next_tx_id();
    RequestHeader make_req_header(int32_t action, int64_t conn_id = 0, int32_t tx_id = 0);
    ReplyHeader make_reply_header(int32_t action, const RequestHeader& req, int64_t start_ms);

    uint16_t req_port_;
    uint16_t bound_port_ = 0;
    int32_t network_;
    uint8_t proto_;
    std::string bind_ip_;
    Endpoint self_ep_;
    crypto::Hash20 node_id_{};
    int32_t instance_id_ = 0;
    crypto::Hash16 spoof_key_{};

    int sock_ = -1;
    std::atomic<bool> running_{false};
    std::thread recv_thread_;
    std::atomic<int32_t> tx_counter_{100};

    DhtDb db_;

    mutable std::mutex contacts_mu_;
    std::map<crypto::Hash20, Contact> contacts_;

    std::mutex pending_mu_;
    std::map<int32_t, std::shared_ptr<PendingReply>> pending_;

    std::mutex handlers_mu_;
    std::map<crypto::Hash20, TransferHandler> handlers_;

    std::mutex data_pending_mu_;
    std::map<std::string, std::shared_ptr<PendingData>> data_pending_;
    std::map<std::string, InflightReassembly> inbound_reassembly_;
};

} // namespace biglybt::azdht
