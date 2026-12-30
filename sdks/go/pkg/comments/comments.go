package comments

import (
	"encoding/hex"
	"fmt"
	"strings"

	"biglybt-sdk/pkg/ddb"
	"biglybt-sdk/pkg/msgsync"
	"biglybt-sdk/pkg/rating"
)

// ChannelKey returns the per-torrent azmsgsync channel key:
// "Download: <torrent_name> {<UPPER_HEX_INFOHASH>}".
// Returns ("", false) for private torrents per bep_biglybt_ratings_comments.rst.
func ChannelKey(torrentName string, infoHash [20]byte, isPrivate bool) (string, bool) {
	if isPrivate {
		return "", false
	}
	return fmt.Sprintf("Download: %s {%s}", torrentName, strings.ToUpper(hex.EncodeToString(infoHash[:]))), true
}

// FormatRatingCrossPost formats the cross-post message text from azrating.
func FormatRatingCrossPost(score int, comment string) string {
	if strings.TrimSpace(comment) == "" {
		return fmt.Sprintf("Rating: %d", score)
	}
	return fmt.Sprintf("Rating: %d, %s", score, comment)
}

// PublishRatingAndCrossPost publishes an azrating entry to the DDB and
// cross-posts a summary message with origin flag {"o": 1} into the per-torrent
// azmsgsync chat channel (when non-private and channel is provided).
func PublishRatingAndCrossPost(
	ddbClient *ddb.Client,
	ch *msgsync.Channel,
	infoHash [20]byte,
	r rating.Rating,
	isPrivate bool,
) (int, *msgsync.SyncMessage, error) {
	stored, err := rating.Put(ddbClient, infoHash, r)
	if err != nil {
		return 0, nil, err
	}
	if isPrivate || ch == nil {
		return stored, nil, nil
	}
	nick := r.Nick
	if nick == "" {
		nick = rating.DefaultAnonNick
	}
	text := FormatRatingCrossPost(r.Score, r.Comment)
	msg, err := ch.SendMessage(nick, text, &msgsync.MessageFlags{
		Origin: msgsync.OriginRatings, // "o": 1
	})
	if err != nil {
		return stored, nil, err
	}
	return stored, &msg, nil
}
