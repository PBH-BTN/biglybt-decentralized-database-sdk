use std::net::SocketAddr;
use std::time::Duration;

use crate::azdht::AzDhtNode;
use crate::crypto::to_hex_upper;
use crate::ddb::DdbClient;
use crate::msgsync::{ChatMessage, MsgSyncChannel, ORIGIN_RATINGS, ORIGIN_USER};
use crate::rating;

/// Derives the per-torrent `azmsgsync` channel key:
/// `"Download: " || torrent_name || " {" || UPPER_HEX(infohash) || "}"`.
/// Returns `None` for private torrents.
pub fn torrent_chat_key(torrent_name: &str, infohash: &[u8; 20], is_private: bool) -> Option<String> {
    if is_private {
        return None;
    }
    Some(format!("Download: {} {{{}}}", torrent_name, to_hex_upper(infohash)))
}

/// Formats the cross-posted rating message text per `bep_biglybt_ratings_comments.rst`.
pub fn format_rating_crosspost(score: i64, comment: &str) -> String {
    if comment.is_empty() {
        format!("Rating: {}", score)
    } else {
        format!("Rating: {}, {}", score, comment)
    }
}

/// High-level helper combining `azrating` publication with `"o": 1` cross-posting
/// into the per-torrent `azmsgsync` comment channel.
pub fn post_rating_and_crosspost(
    node: &AzDhtNode,
    torrent_name: &str,
    infohash: &[u8; 20],
    is_private: bool,
    score: i64,
    nick: &str,
    comment: &str,
    bootstrap: &[SocketAddr],
    timeout: Duration,
) -> Result<(usize, Option<ChatMessage>), String> {
    let ddb = DdbClient::new(node.clone());
    let stored = rating::publish_rating(&ddb, infohash, score, nick, comment, bootstrap, timeout)?;
    let chat_msg = if let Some(chan_key) = torrent_chat_key(torrent_name, infohash, is_private) {
        let chan = MsgSyncChannel::new(node.clone(), &chan_key);
        let text = format_rating_crosspost(score, comment);
        let msg = chan.post_message(nick, &text, ORIGIN_RATINGS)?;
        Some(msg)
    } else {
        None
    };
    Ok((stored, chat_msg))
}

/// Posts a user comment (`"o": 0`) to a per-torrent `azmsgsync` channel.
pub fn post_torrent_comment(
    chan: &MsgSyncChannel,
    nick: &str,
    text: &str,
) -> Result<ChatMessage, String> {
    chan.post_message(nick, text, ORIGIN_USER)
}
