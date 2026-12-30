package com.biglybt.sdk;

/**
 * BiglyBT decentralized torrent comments client combining {@code azrating} and
 * per-torrent {@code azmsgsync} channels ({@code "Download: <name> {<INFOHASH_HEX>}"})
 * with structured rating cross-posting ({@code "o": 1}).
 */
public final class TorrentCommentClient {

    public static final int ORIGIN_USER = 0;
    public static final int ORIGIN_RATINGS = 1;
    public static final int ORIGIN_SEED_REQ = 2;
    public static final int ORIGIN_SUBS = 3;
    public static final int ORIGIN_SEARCH = 4;

    private final TorrentRatingClient ratingClient;

    public TorrentCommentClient(TorrentRatingClient ratingClient) {
        this.ratingClient = ratingClient;
    }

    /**
     * Derives the per-torrent {@code azmsgsync} channel key.
     * Returns {@code null} for private torrents as required by the BEP.
     */
    public static String getTorrentChannelKey(String torrentName, byte[] infohash20, boolean isPrivate) {
        if (isPrivate) {
            return null;
        }
        if (infohash20 == null || infohash20.length != 20) {
            throw new IllegalArgumentException("infohash must be 20 bytes");
        }
        return "Download: " + torrentName + " {" + AzDhtCodec.bytesToUpperHex(infohash20) + "}";
    }

    public static String formatCrossPostText(int score, String comment) {
        if (comment == null || comment.isEmpty()) {
            return "Rating: " + score;
        }
        return "Rating: " + score + ", " + comment;
    }

    /**
     * Posts a rating via {@code azrating} and cross-posts the formatted summary
     * message with origin flag {@code "o": 1} into the per-torrent {@code azmsgsync} channel.
     */
    public MsgSyncChatClient.ChatMessage postRatingAndComment(
            AzDhtNode node,
            String torrentName,
            byte[] infohash20,
            boolean isPrivate,
            int score,
            String nickname,
            String comment,
            long timeoutMs) {
        ratingClient.putRating(infohash20, score, nickname, comment, timeoutMs);
        String channelKey = getTorrentChannelKey(torrentName, infohash20, isPrivate);
        if (channelKey == null) {
            return null;
        }
        MsgSyncChatClient chat = new MsgSyncChatClient(node, channelKey);
        String crossPostText = formatCrossPostText(score, comment);
        return chat.postMessage(nickname, crossPostText, ORIGIN_RATINGS);
    }

    public MsgSyncChatClient.ChatMessage postComment(MsgSyncChatClient channelChat, String nickname, String comment) {
        return channelChat.postMessage(nickname, comment, ORIGIN_USER);
    }
}
