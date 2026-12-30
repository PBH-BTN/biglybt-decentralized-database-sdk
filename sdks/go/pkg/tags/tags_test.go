package tags

import (
	"reflect"
	"testing"
)

func TestTagBlobRoundTripAndBudget(t *testing.T) {
	in := []string{"Linux", "ISO", "_hybrid_", "Ubuntu"}
	blob := EncodeTagBlob(in, false)
	if len(blob) > MaxTagsTotalLength {
		t.Fatalf("blob too large: %d > %d", len(blob), MaxTagsTotalLength)
	}
	got := DecodeTagBlob(blob)
	want := []string{"linux", "iso", "_hybrid_", "ubuntu"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	filtered := FilterUserTags(got)
	wantFiltered := []string{"linux", "iso", "ubuntu"}
	if !reflect.DeepEqual(filtered, wantFiltered) {
		t.Fatalf("filtered got %v, want %v", filtered, wantFiltered)
	}
}

func TestAssocRecordRoundTrip(t *testing.T) {
	var ih [20]byte
	ih[0] = 0xAB
	ih[19] = 0xCD
	rec := AssocRecord{
		Title:      "Example Torrent",
		Rand:       42,
		TargetHash: ih,
		HasHash:    true,
		SourceTags: []string{"linux", "iso"},
		Bucket:     7,
		HasBucket:  true,
		Seeds:      10,
		Leechers:   2,
	}
	enc, err := rec.Encode(false)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if dec.Title != rec.Title || dec.Rand != rec.Rand || dec.NetworkMask != NetPublic {
		t.Fatalf("decoded mismatch: %+v", dec)
	}
	if dec.Seeds != 10 || dec.Leechers != 2 {
		t.Fatalf("scrape mismatch: seeds=%d leechers=%d", dec.Seeds, dec.Leechers)
	}
	key := RawKey(ih)
	if len(key) != 53 {
		t.Fatalf("raw key len = %d, want 53", len(key))
	}
}
