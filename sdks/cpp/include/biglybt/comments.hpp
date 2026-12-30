#pragma once

#include "biglybt/crypto.hpp"
#include "biglybt/msgsync.hpp"
#include "biglybt/rating.hpp"

#include <optional>
#include <string>

namespace biglybt::comments {

constexpr int64_t ORIGIN_USER     = 0;
constexpr int64_t ORIGIN_RATINGS  = 1;
constexpr int64_t ORIGIN_SEED_REQ = 2;
constexpr int64_t ORIGIN_SUBS     = 3;
constexpr int64_t ORIGIN_SEARCH   = 4;

// Returns "Download: <torrent_name> {<INFOHASH_HEX>}" or std::nullopt if is_private == true
std::optional<std::string> torrent_channel_key(const std::string& torrent_name,
                                               const crypto::Hash20& infohash,
                                               bool is_private = false);

// Format cross-post text for azrating -> per-torrent azmsgsync channel
// Without comment: "Rating: <score>"
// With comment:    "Rating: <score>, <comment>"
std::string format_rating_crosspost(int score, const std::string& comment = "");

// Cross-post a rating message to a per-torrent MsgSyncClient with origin flag {"o": 1}
msgsync::ChatMessage crosspost_rating(msgsync::MsgSyncClient& chat,
                                      int score,
                                      const std::string& comment = "",
                                      const std::string& nick = "");

} // namespace biglybt::comments
