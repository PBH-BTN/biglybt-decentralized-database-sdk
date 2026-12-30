package azdht

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"sync"
	"time"
)

type dbEntry struct {
	values      []TransportValue
	divType     uint8
	totalBytes  int
	readSamples []time.Time
}

// DHTDB is a local in-memory DHT database supporting value flags, size limits,
// and frequency/size-based diversification per bep_biglybt_ddb.rst.
type DHTDB struct {
	mu           sync.RWMutex
	entries      map[string]*dbEntry
	blockedKeys  map[string]bool
	totalBytes   int
	maxTotalSize int
}

// NewDHTDB creates a new local DHT database.
func NewDHTDB() *DHTDB {
	return &DHTDB{
		entries:      make(map[string]*dbEntry),
		blockedKeys:  make(map[string]bool),
		maxTotalSize: MaxTotalDBSize,
	}
}

func dbKeyStr(key []byte) string {
	return hex.EncodeToString(key)
}

// DiversifyKey computes SHA-1(key || uint8(offset)) for offset in 0..9.
func DiversifyKey(key []byte, offset uint8) [20]byte {
	buf := make([]byte, len(key)+1)
	copy(buf, key)
	buf[len(key)] = offset
	return sha1.Sum(buf)
}

// Store inserts or updates values for key and returns the key's diversification type.
func (db *DHTDB) Store(key []byte, vals []TransportValue) uint8 {
	ks := dbKeyStr(key)

	db.mu.Lock()
	defer db.mu.Unlock()

	if db.blockedKeys[ks] {
		return DTNone
	}
	e, ok := db.entries[ks]
	if !ok {
		e = &dbEntry{divType: DTNone}
		db.entries[ks] = e
	}

	for _, nv := range vals {
		if len(nv.Value) > MaxValueSize {
			continue
		}
		if db.totalBytes+len(nv.Value) > db.maxTotalSize {
			continue
		}
		replaced := false
		for i, existing := range e.values {
			// Replace identical value from same originator address.
			if bytes.Equal(existing.Value, nv.Value) ||
				(existing.Originator.Address.Port == nv.Originator.Address.Port &&
					existing.Originator.Address.IP.Equal(nv.Originator.Address.IP) &&
					existing.Flags&uint8(FlagMultiValue) == 0 && nv.Flags&uint8(FlagMultiValue) == 0 &&
					existing.Flags&uint8(FlagAnon) == 0 && nv.Flags&uint8(FlagAnon) == 0) {
				db.totalBytes -= len(existing.Value)
				e.totalBytes -= len(existing.Value)
				e.values[i] = nv
				db.totalBytes += len(nv.Value)
				e.totalBytes += len(nv.Value)
				replaced = true
				break
			}
		}
		if !replaced {
			e.values = append(e.values, nv)
			e.totalBytes += len(nv.Value)
			db.totalBytes += len(nv.Value)
		}
	}

	// Update size-based diversification threshold.
	if e.divType == DTNone && (e.totalBytes > LocalDivSizeLimit || len(e.values) > LocalDivEntriesLimit) {
		e.divType = DTSize
	}
	return e.divType
}

// Lookup retrieves stored values for key along with its diversification type.
func (db *DHTDB) Lookup(key []byte, maxValues int) ([]TransportValue, uint8, bool) {
	ks := dbKeyStr(key)

	db.mu.Lock()
	defer db.mu.Unlock()

	e, ok := db.entries[ks]
	if !ok || len(e.values) == 0 {
		return nil, DTNone, false
	}

	// Track read frequency for DT_FREQUENCY diversification.
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	kept := e.readSamples[:0]
	for _, ts := range e.readSamples {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	e.readSamples = append(kept, now)
	if e.divType == DTNone && len(e.readSamples) >= LocalDivReadsPerMin {
		e.divType = DTFrequency
	}

	n := len(e.values)
	if maxValues > 0 && maxValues < n {
		n = maxValues
	}
	out := make([]TransportValue, n)
	copy(out, e.values[:n])
	return out, e.divType, true
}

// BlockKey marks a key as blocked.
func (db *DHTDB) BlockKey(key []byte) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.blockedKeys[dbKeyStr(key)] = true
}

// IsBlocked returns true if key is blocked.
func (db *DHTDB) IsBlocked(key []byte) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.blockedKeys[dbKeyStr(key)]
}

// Stats returns (keyCount, valueCount, totalBytes, freqDivCount, sizeDivCount).
func (db *DHTDB) Stats() (int64, int64, int64, int64, int64) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var keys, vals, freqDiv, sizeDiv int64
	keys = int64(len(db.entries))
	for _, e := range db.entries {
		vals += int64(len(e.values))
		if e.divType == DTFrequency {
			freqDiv++
		} else if e.divType == DTSize {
			sizeDiv++
		}
	}
	return keys, vals, int64(db.totalBytes), freqDiv, sizeDiv
}
