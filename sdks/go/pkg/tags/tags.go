package tags

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"unicode/utf8"

	"biglybt-sdk/pkg/azdht"
	"biglybt-sdk/pkg/bencode"
	"biglybt-sdk/pkg/ddb"
)

const (
	KeyPrefix           = "az:rcm:assoc:"
	MaxTitleLength      = 80
	MaxTagLength        = 20
	MaxTagsTotalLength  = 64
	MaxSwarmTags        = 16
	VersionInitial      = 0
	VersionBetterScrape = 1

	NetPublic = 0x01
	NetI2P    = 0x02
	NetTor    = 0x04
)

// AssocRecord represents a BiglyBT RCM association record carrying swarm tags.
type AssocRecord struct {
	Title       string   // "d" (<= 80 chars)
	Rand        int      // "r" (0..999)
	TargetHash  [20]byte // "h" (XOR "t")
	HasHash     bool
	Tracker     string   // "t" (XOR "h")
	PubHours    int64    // "p"
	Version     int      // "v" (0 or 1)
	Leechers    int      // "l"
	Seeds       int      // "z"
	SizeBytes   int64    // "s"
	TargetTags  []string // "g"
	SourceTags  []string // "m"
	Bucket      int      // "b" (with "m")
	HasBucket   bool
	NetworkMask int      // "o" (default NetPublic=0x01)
}

// RawKey returns the 53-byte DDB raw key: "az:rcm:assoc:" || UPPER_HEX(infohash).
func RawKey(infoHash [20]byte) []byte {
	return []byte(KeyPrefix + strings.ToUpper(hex.EncodeToString(infoHash[:])))
}

// DedupeKey returns the composite deduplication key: title + " % " + rand.
func (r AssocRecord) DedupeKey() string {
	return fmt.Sprintf("%s %% %d", r.Title, r.Rand)
}

// IsSyntheticTag returns true for internal underscore-delimited tags (e.g. _hybrid_, _v2_).
func IsSyntheticTag(tag string) bool {
	return len(tag) >= 2 && strings.HasPrefix(tag, "_") && strings.HasSuffix(tag, "_")
}

// FilterUserTags drops synthetic tags and caps the list at MaxSwarmTags (16).
func FilterUserTags(tags []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, t := range tags {
		if IsSyntheticTag(t) || t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
		if len(out) >= MaxSwarmTags {
			break
		}
	}
	return out
}

// TruncateTag truncates tag to <= 20 chars and <= 20 UTF-8 bytes.
func TruncateTag(tag string) string {
	runes := []rune(tag)
	if len(runes) > MaxTagLength {
		runes = runes[:MaxTagLength]
	}
	for len(runes) > 0 && len(string(runes)) > MaxTagLength {
		runes = runes[:len(runes)-1]
	}
	return string(runes)
}

// EncodeTagBlob encodes tags into concatenated uint8(len) || utf8_bytes,
// lowercased, shuffled, truncated, and capped at 64 bytes total.
func EncodeTagBlob(tags []string, shuffle bool) []byte {
	if len(tags) == 0 {
		return nil
	}
	candidates := make([]string, len(tags))
	for i, t := range tags {
		candidates[i] = strings.ToLower(strings.TrimSpace(t))
	}
	if shuffle {
		rand.Shuffle(len(candidates), func(i, j int) {
			candidates[i], candidates[j] = candidates[j], candidates[i]
		})
	}
	var out []byte
	for _, t := range candidates {
		if t == "" {
			continue
		}
		t = TruncateTag(t)
		tb := []byte(t)
		if len(tb) > MaxTagLength {
			continue
		}
		rem := MaxTagsTotalLength - len(out)
		if rem < len(tb)+1 {
			break
		}
		out = append(out, byte(len(tb)))
		out = append(out, tb...)
	}
	return out
}

// DecodeTagBlob decodes a binary tag list blob per bep_biglybt_tag_exchange.rst.
func DecodeTagBlob(blob []byte) []string {
	var out []string
	pos := 0
	for pos < len(blob) {
		tagLen := int(blob[pos])
		pos++
		if tagLen > MaxTagLength || pos+tagLen > len(blob) {
			break
		}
		s := string(blob[pos : pos+tagLen])
		if utf8.ValidString(s) && s != "" {
			out = append(out, s)
		}
		pos += tagLen
	}
	return out
}

func truncateChars(s string, maxChars int) string {
	r := []rune(s)
	if len(r) > maxChars {
		return string(r[:maxChars])
	}
	return s
}

// Encode encodes an AssocRecord into canonical Bencode.
func (r AssocRecord) Encode(shuffleTags bool) ([]byte, error) {
	if !r.HasHash && r.Tracker == "" {
		return nil, errors.New("tags: AssocRecord requires either TargetHash ('h') or Tracker ('t')")
	}
	title := truncateChars(r.Title, MaxTitleLength)
	d := map[string]interface{}{
		"d": title,
		"r": int64(r.Rand % 1000),
	}
	if r.HasHash {
		h := make([]byte, 20)
		copy(h, r.TargetHash[:])
		d["h"] = h
	} else {
		d["t"] = r.Tracker
	}
	if r.PubHours > 0 {
		d["p"] = r.PubHours
	}
	if r.Version > 0 {
		d["v"] = int64(r.Version)
	}
	if r.Leechers > 0 {
		d["l"] = int64(r.Leechers)
	}
	if r.Seeds > 0 {
		d["z"] = int64(r.Seeds)
	}
	if r.SizeBytes != 0 {
		d["s"] = r.SizeBytes
	}
	if g := EncodeTagBlob(r.TargetTags, shuffleTags); len(g) > 0 {
		d["g"] = g
	}
	if m := EncodeTagBlob(r.SourceTags, shuffleTags); len(m) > 0 {
		d["m"] = m
		if r.HasBucket {
			d["b"] = int64(r.Bucket % 100)
		}
	}
	if r.NetworkMask != 0 && r.NetworkMask != NetPublic {
		d["o"] = int64(r.NetworkMask & 0xFF)
	}
	return bencode.Encode(d)
}

// Decode parses a Bencoded AssocRecord.
func Decode(data []byte) (AssocRecord, error) {
	d, err := bencode.DecodeDict(data)
	if err != nil {
		return AssocRecord{}, err
	}
	var r AssocRecord
	r.Title, _ = bencode.GetString(d, "d")
	if rv, ok := bencode.GetInt(d, "r"); ok {
		r.Rand = int(rv)
	}
	if h, ok := bencode.GetBytes(d, "h"); ok && len(h) == 20 {
		copy(r.TargetHash[:], h)
		r.HasHash = true
	}
	if t, ok := bencode.GetString(d, "t"); ok {
		r.Tracker = t
	}
	if p, ok := bencode.GetInt(d, "p"); ok {
		r.PubHours = p
	}
	if v, ok := bencode.GetInt(d, "v"); ok {
		r.Version = int(v)
	}
	if l, ok := bencode.GetInt(d, "l"); ok {
		r.Leechers = int(l)
	}
	if z, ok := bencode.GetInt(d, "z"); ok {
		r.Seeds = int(z)
	}
	if s, ok := bencode.GetInt(d, "s"); ok {
		r.SizeBytes = s
	}
	if g, ok := bencode.GetBytes(d, "g"); ok {
		r.TargetTags = DecodeTagBlob(g)
	}
	if m, ok := bencode.GetBytes(d, "m"); ok {
		r.SourceTags = DecodeTagBlob(m)
	}
	if b, ok := bencode.GetInt(d, "b"); ok {
		r.Bucket = int(b)
		r.HasBucket = true
	}
	if o, ok := bencode.GetInt(d, "o"); ok {
		r.NetworkMask = int(o & 0xFF)
	} else {
		r.NetworkMask = NetPublic
	}
	return r, nil
}

// ShouldPublish implements the BEP probabilistic publish throttling formula.
func ShouldPublish(hits int, diversified bool, hasMyTags bool) bool {
	cutoff := 10
	if hasMyTags {
		cutoff = 20
	}
	if diversified || hits >= cutoff {
		return false
	}
	if hits <= cutoff/2 {
		return true
	}
	return rand.Intn(hits-(cutoff/2)+1) == 0
}

// Put publishes an association record under "az:rcm:assoc:<UPPER_HEX>" with FLAG_ANON.
func Put(client *ddb.Client, fromHash [20]byte, rec AssocRecord) (int, error) {
	payload, err := rec.Encode(true)
	if err != nil {
		return 0, err
	}
	return client.Put(RawKey(fromHash), payload, azdht.FlagSingleValue|azdht.FlagAnon)
}

// Get retrieves and deduplicates association records for fromHash.
func Get(client *ddb.Client, fromHash [20]byte, maxValues int) ([]AssocRecord, []string, error) {
	if maxValues <= 0 {
		maxValues = 30
	}
	vals, _, err := client.Get(RawKey(fromHash), azdht.FlagSingleValue, maxValues)
	if err != nil {
		return nil, nil, err
	}
	seen := make(map[string]bool)
	var records []AssocRecord
	var allTags []string
	for _, v := range vals {
		rec, err := Decode(v.Value)
		if err != nil {
			continue
		}
		dk := rec.DedupeKey()
		if seen[dk] {
			continue
		}
		seen[dk] = true
		records = append(records, rec)
		allTags = append(allTags, rec.SourceTags...)
		allTags = append(allTags, rec.TargetTags...)
	}
	return records, FilterUserTags(allTags), nil
}
