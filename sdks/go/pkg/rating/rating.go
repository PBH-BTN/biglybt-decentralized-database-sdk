package rating

import (
	"errors"
	"fmt"
	"math"

	"biglybt-sdk/pkg/azdht"
	"biglybt-sdk/pkg/bencode"
	"biglybt-sdk/pkg/ddb"
)

const (
	MaxScore       = 5
	MaxValueBytes  = 509
	RatingSuffix   = ".rating"
	DefaultAnonNick = "Anonymous"
)

// Rating represents a single azrating v1.9 DHT entry.
type Rating struct {
	Score   int
	Nick    string
	Comment string
}

// Aggregate holds aggregated ratings and truncated mean score.
type Aggregate struct {
	Count int
	Mean  float64 // truncated (not rounded) to 1 decimal place
	Items []Rating
}

// RawKey returns the 27-byte DDB raw key: infohash[0..19] || ".rating".
func RawKey(infoHash [20]byte) []byte {
	key := make([]byte, 27)
	copy(key[:20], infoHash[:])
	copy(key[20:], RatingSuffix)
	return key
}

// Encode encodes a Rating to canonical Bencode, enforcing score 1..5 and <= 509B.
func (r Rating) Encode() ([]byte, error) {
	if r.Score < 1 || r.Score > MaxScore {
		return nil, fmt.Errorf("rating: score %d must be in 1..%d", r.Score, MaxScore)
	}
	nick := r.Nick
	if r.Comment == "" {
		nick = ""
	} else if nick == "" {
		nick = DefaultAnonNick
	}
	d := map[string]interface{}{
		"s": int64(r.Score),
		"n": nick,
		"c": r.Comment,
	}
	enc, err := bencode.Encode(d)
	if err != nil {
		return nil, err
	}
	if len(enc) > MaxValueBytes {
		return nil, fmt.Errorf("rating: encoded size %d exceeds %d bytes", len(enc), MaxValueBytes)
	}
	return enc, nil
}

// Decode parses a Bencoded azrating payload.
func Decode(data []byte) (Rating, error) {
	if len(data) > MaxValueBytes {
		return Rating{}, fmt.Errorf("rating: payload size %d exceeds %d bytes", len(data), MaxValueBytes)
	}
	d, err := bencode.DecodeDict(data)
	if err != nil {
		return Rating{}, err
	}
	score, ok := bencode.GetInt(d, "s")
	if !ok {
		return Rating{}, errors.New("rating: missing score 's'")
	}
	if score < 1 || score > MaxScore {
		return Rating{}, fmt.Errorf("rating: invalid score %d", score)
	}
	nick, _ := bencode.GetString(d, "n")
	if nick == "" {
		nick = DefaultAnonNick
	}
	comment, _ := bencode.GetString(d, "c")
	return Rating{
		Score:   int(score),
		Nick:    nick,
		Comment: comment,
	}, nil
}

// ComputeAggregate aggregates valid ratings (1..5) and truncates the mean to 1 decimal place.
func ComputeAggregate(ratings []Rating) Aggregate {
	var valid []Rating
	sum := 0
	for _, r := range ratings {
		if r.Score <= 0 || r.Score > MaxScore {
			continue
		}
		valid = append(valid, r)
		sum += r.Score
	}
	if len(valid) == 0 {
		return Aggregate{}
	}
	rawMean := float64(sum) / float64(len(valid))
	// BEP rule: truncate (do not round) to 1 decimal place.
	trunc := math.Trunc(rawMean*10) / 10
	return Aggregate{
		Count: len(valid),
		Mean:  trunc,
		Items: valid,
	}
}

// Put publishes a rating to the DDB with FLAG_ANON (0x0010).
func Put(client *ddb.Client, infoHash [20]byte, r Rating) (int, error) {
	payload, err := r.Encode()
	if err != nil {
		return 0, err
	}
	return client.Put(RawKey(infoHash), payload, azdht.FlagSingleValue|azdht.FlagAnon)
}

// Get fetches and aggregates ratings for infoHash from the DDB.
func Get(client *ddb.Client, infoHash [20]byte, maxValues int) (Aggregate, error) {
	if maxValues <= 0 {
		maxValues = 32
	}
	vals, _, err := client.Get(RawKey(infoHash), azdht.FlagSingleValue, maxValues)
	if err != nil {
		return Aggregate{}, err
	}
	var ratings []Rating
	for _, v := range vals {
		r, err := Decode(v.Value)
		if err != nil {
			continue
		}
		ratings = append(ratings, r)
	}
	return ComputeAggregate(ratings), nil
}
