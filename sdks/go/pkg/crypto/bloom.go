package crypto

import (
	"errors"
	"fmt"

	"biglybt-sdk/pkg/bencode"
)

// BloomFilterAddOnly implements BiglyBT's BloomFilterAddOnly wire format and
// exact signed 32-bit two's-complement hashing.
type BloomFilterAddOnly struct {
	Max   int32
	Count int32
	Map   []byte
}

// NewBloomFilterAddOnly creates an empty Bloom filter with an odd capacity >= 65.
func NewBloomFilterAddOnly(maxEntries int32) *BloomFilterAddOnly {
	if maxEntries < 65 {
		maxEntries = 65
	}
	if maxEntries%2 == 0 {
		maxEntries++
	}
	mapLen := (maxEntries + 7) / 8
	return &BloomFilterAddOnly{
		Max:   maxEntries,
		Count: 0,
		Map:   make([]byte, mapLen),
	}
}

// hashBase computes Java int32: res = 0x51f7ac81; for b in data: res = int32(res*191 + (b & 0xff)).
func bloomHashBase(data []byte) int32 {
	res := int32(0x51f7ac81)
	for _, b := range data {
		res = res*191 + int32(b)
	}
	return res
}

func bloomHashes(data []byte) [5]int32 {
	v := bloomHashBase(data)
	return [5]int32{
		v,
		v * v,
		v*2 + 51,
		v*3 + 145,
		v*5 + 216,
	}
}

// cRemAbs computes abs(h % max) with Go/C/Java truncated remainder semantics.
func cRemAbs(h, max int32) int {
	r := h % max
	if r < 0 {
		r = -r
	}
	return int(r)
}

// Add inserts data into the Bloom filter.
func (bf *BloomFilterAddOnly) Add(data []byte) {
	hashes := bloomHashes(data)
	for _, h := range hashes {
		idx := cRemAbs(h, bf.Max)
		bf.Map[idx/8] |= 1 << uint(idx%8)
	}
	bf.Count++
}

// Contains checks whether data may be present in the Bloom filter.
func (bf *BloomFilterAddOnly) Contains(data []byte) bool {
	if bf == nil || bf.Max <= 0 || len(bf.Map) == 0 {
		return false
	}
	hashes := bloomHashes(data)
	for _, h := range hashes {
		idx := cRemAbs(h, bf.Max)
		byteIdx := idx / 8
		if byteIdx >= len(bf.Map) {
			return false
		}
		if (bf.Map[byteIdx] & (1 << uint(idx%8))) == 0 {
			return false
		}
	}
	return true
}

// ToMap converts the Bloom filter to its Bencode dictionary representation.
func (bf *BloomFilterAddOnly) ToMap() map[string]interface{} {
	cp := make([]byte, len(bf.Map))
	copy(cp, bf.Map)
	return map[string]interface{}{
		"_impl":  ".BloomFilterAddOnly",
		"_max":   int64(bf.Max),
		"_count": int64(bf.Count),
		"map":    cp,
	}
}

// BloomFilterFromMap parses a BloomFilterAddOnly from a decoded Bencode dict.
func BloomFilterFromMap(m map[string]interface{}) (*BloomFilterAddOnly, error) {
	if m == nil {
		return nil, errors.New("bloom: nil map")
	}
	maxVal, ok := bencode.GetInt(m, "_max")
	if !ok || maxVal <= 0 {
		return nil, errors.New("bloom: invalid or missing _max")
	}
	countVal, _ := bencode.GetInt(m, "_count")
	rawMap, ok := bencode.GetBytes(m, "map")
	if !ok {
		return nil, errors.New("bloom: missing map bytes")
	}
	expected := int((maxVal + 7) / 8)
	if len(rawMap) < expected {
		return nil, fmt.Errorf("bloom: map too short: got %d, want >= %d", len(rawMap), expected)
	}
	cp := make([]byte, len(rawMap))
	copy(cp, rawMap)
	return &BloomFilterAddOnly{
		Max:   int32(maxVal),
		Count: int32(countVal),
		Map:   cp,
	}, nil
}
