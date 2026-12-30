package bencode

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	input := map[string]interface{}{
		"s": int64(5),
		"n": "Anonymous",
		"c": "Clean, fast seed.",
	}
	enc, err := Encode(input)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	expected := "d1:c17:Clean, fast seed.1:n9:Anonymous1:si5ee"
	if string(enc) != expected {
		t.Fatalf("got %q, want %q", string(enc), expected)
	}
	dec, err := DecodeDict(enc)
	if err != nil {
		t.Fatalf("DecodeDict failed: %v", err)
	}
	if s, ok := GetInt(dec, "s"); !ok || s != 5 {
		t.Fatalf("s = %v, %v", s, ok)
	}
	if n, ok := GetString(dec, "n"); !ok || n != "Anonymous" {
		t.Fatalf("n = %q, %v", n, ok)
	}
	if c, ok := GetString(dec, "c"); !ok || c != "Clean, fast seed." {
		t.Fatalf("c = %q, %v", c, ok)
	}
}

func TestBinaryAndNested(t *testing.T) {
	raw := []byte{0x00, 0xff, 0x01, 0xfe}
	input := map[string]interface{}{
		"z": int64(-42),
		"b": raw,
		"l": []interface{}{int64(0), "hi"},
	}
	enc := MustEncode(input)
	dec, err := DecodeExact(enc)
	if err != nil {
		t.Fatalf("DecodeExact failed: %v", err)
	}
	m := dec.(map[string]interface{})
	if b, ok := GetBytes(m, "b"); !ok || !bytes.Equal(b, raw) {
		t.Fatalf("b mismatch: %x", b)
	}
	if z, ok := GetInt(m, "z"); !ok || z != -42 {
		t.Fatalf("z mismatch: %d", z)
	}
}
