#pragma once

#include "biglybt/azdht.hpp"
#include "biglybt/bencode.hpp"
#include "biglybt/crypto.hpp"

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace biglybt::msgsync {

constexpr int64_t PROTOCOL_VERSION = 5;
constexpr int64_t MIN_VERSION = 4;
constexpr size_t MAX_MESSAGES = 128;
constexpr size_t MAX_NODES = 128;
constexpr size_t MAX_MESSAGE_SIZE = 600;
constexpr size_t MAX_MESSAGE_REPLY_SIZE = 4096;

constexpr int64_t RT_SYNC_REQUEST = 0;
constexpr int64_t RT_SYNC_REPLY   = 1;
constexpr int64_t RT_DH_REQUEST   = 2;
constexpr int64_t RT_DH_REPLY     = 3;

constexpr int64_t STATUS_OK       = 1;
constexpr int64_t STATUS_LOOPBACK = 2;

struct ChatMessage {
    crypto::Bytes node_uid;     // 8 bytes
    crypto::Bytes msg_id;       // 8 bytes
    crypto::Bytes content;      // bencoded BuddyPluginBeta dict (<= 600 bytes)
    crypto::Bytes signature;    // DER SHA1withECDSA
    crypto::Bytes pubkey;       // 49B uncompressed prime192v2 pubkey (optional)
    int64_t age_secs = 0;
    int64_t received_ms = 0;
    crypto::Bytes history;      // 0..80 bytes

    // Decoded BuddyPluginBeta fields
    std::string nick;
    std::string display_name() const;
    std::optional<bencode::Value> contact;
    std::string text;
    int64_t seq = 0;
    crypto::Bytes previous;
    uint64_t arrival = 0;
    crypto::Bytes conversation_id() const;
    int64_t origin_flag = 0;    // "f"."o": 0=user, 1=ratings, 2=seed_req, 3=subs, 4=search
    int64_t tz_offset_sec = 0;  // "zo"

    std::string dedup_key() const;
    bencode::Value to_bencode() const;
    static std::optional<ChatMessage> from_bencode(const bencode::Value& v, bool verify_sig = true);
    void decode_content();
};

std::vector<ChatMessage> conversation_order(std::vector<ChatMessage> messages);

struct PeekResult {
    int64_t total_nodes = 0;
    int64_t live_nodes = 0;
    int64_t estimated_nodes = 0;
    int64_t msg_count = 0;
};

class MsgSyncClient {
public:
    MsgSyncClient(azdht::AzDhtNode& dht, std::string channel_key, std::string nick = "BiglyBTSDK");
    ~MsgSyncClient();

    MsgSyncClient(const MsgSyncClient&) = delete;
    MsgSyncClient& operator=(const MsgSyncClient&) = delete;

    const std::string& channel_key() const { return channel_key_; }
    std::vector<azdht::Endpoint> discover_peers(int timeout_ms);
    const crypto::ChannelKeys& keys() const { return keys_; }
    const crypto::Bytes& uid() const { return uid_; }
    const crypto::ECKeyPair& keypair() const { return kp_; }

    // Register ACT_DATA transfer handlers on the AzDhtNode
    void start();
    void stop();

    // Register this node's UID on DHT under dht_listen_key
    size_t announce_to_dht(int timeout_ms = 2500);

    // Send a chat message locally (and optionally sync immediately to peer)
    ChatMessage post_message(const std::string& text,
                             const std::string& nick_override = "",
                             int64_t origin_flag = 0,
                             bool include_tz = true);

    // Sync with a specific peer via RT_SYNC_REQUEST / RT_SYNC_REPLY
    size_t sync_with_peer(const azdht::Endpoint& peer, int timeout_ms = 5000);

    // Peek RPC against a peer
    std::optional<PeekResult> peek_peer(const azdht::Endpoint& peer, int timeout_ms = 5000);

    // Get all messages in channel conversation order
    std::vector<ChatMessage> messages() const;
    size_t message_count() const;

    // Build signature input: node_uid(8B) || message_id(8B) || content_bytes
    static crypto::Bytes build_sig_input(const crypto::Bytes& node_uid,
                                         const crypto::Bytes& msg_id,
                                         const crypto::Bytes& content);

private:
    crypto::Bytes handle_call(const azdht::Endpoint& from, const crypto::Bytes& key, const crypto::Bytes& data);
    crypto::Bytes handle_peek(const azdht::Endpoint& from, const crypto::Bytes& key);
    bool add_message_locked(ChatMessage msg);
    crypto::BloomFilterAddOnly build_bloom_locked(const crypto::Bytes& salt) const;
    bencode::Value build_contact_map() const;

    azdht::AzDhtNode& dht_;
    std::string channel_key_;
    std::string nick_;
    crypto::ChannelKeys keys_;
    crypto::Bytes uid_; // 8 bytes
    crypto::ECKeyPair kp_;
    bool started_ = false;

    mutable std::mutex mu_;
    std::map<std::string, ChatMessage> messages_;
    uint64_t next_arrival_ = 0;
    std::vector<ChatMessage> ordered_locked() const;
};

} // namespace biglybt::msgsync
