package rating

import (
	"testing"
)

func TestRatingBEPVector(t *testing.T) {
	r := Rating{
		Score:   5,
		Nick:    "Anonymous",
		Comment: "Clean, fast seed.",
	}
	enc, err := r.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := "d1:c17:Clean, fast seed.1:n9:Anonymous1:si5ee"
	if string(enc) != want {
		t.Fatalf("got %q, want %q", string(enc), want)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if dec != r {
		t.Fatalf("got %+v, want %+v", dec, r)
	}
}

func TestRatingTruncation(t *testing.T) {
	// 5 + 5 + 4 = 14 / 3 = 4.6666... -> truncated to 4.6 (NOT rounded to 4.7)
	agg := ComputeAggregate([]Rating{
		{Score: 5}, {Score: 5}, {Score: 4}, {Score: 0}, {Score: 6},
	})
	if agg.Count != 3 || agg.Mean != 4.6 {
		t.Fatalf("got count=%d mean=%v, want count=3 mean=4.6", agg.Count, agg.Mean)
	}
}
