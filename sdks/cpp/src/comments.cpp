#include "biglybt/comments.hpp"

namespace biglybt::comments {

std::optional<std::string> torrent_channel_key(const std::string& torrent_name,
                                               const crypto::Hash20& infohash,
                                               bool is_private) {
    if (is_private) return std::nullopt;
    return "Download: " + torrent_name + " {" + crypto::hex_encode(infohash, true) + "}";
}

std::string format_rating_crosspost(int score, const std::string& comment) {
    if (comment.empty()) {
        return "Rating: " + std::to_string(score);
    }
    return "Rating: " + std::to_string(score) + ", " + comment;
}

msgsync::ChatMessage crosspost_rating(msgsync::MsgSyncClient& chat,
                                      int score,
                                      const std::string& comment,
                                      const std::string& nick) {
    return chat.post_message(format_rating_crosspost(score, comment), nick, ORIGIN_RATINGS, true);
}

} // namespace biglybt::comments
