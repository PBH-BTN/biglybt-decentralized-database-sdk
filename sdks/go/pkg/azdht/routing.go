package azdht

import (
	"sort"
	"sync"
	"time"
)

type routingEntry struct {
	contact  Contact
	nodeID   [20]byte
	lastSeen time.Time
}

// RoutingTable is a Kademlia routing table with 160 buckets of size k.
type RoutingTable struct {
	mu      sync.RWMutex
	selfID  [20]byte
	k       int
	buckets [160][]routingEntry
}

// NewRoutingTable creates a new Kademlia routing table for selfID.
func NewRoutingTable(selfID [20]byte, k int) *RoutingTable {
	if k <= 0 {
		k = KDefault
	}
	return &RoutingTable{
		selfID: selfID,
		k:      k,
	}
}

func bucketIndex(dist [20]byte) int {
	for i := 0; i < 20; i++ {
		if dist[i] == 0 {
			continue
		}
		for bit := 7; bit >= 0; bit-- {
			if (dist[i] & (1 << uint(bit))) != 0 {
				return (19-i)*8 + bit
			}
		}
	}
	return 0
}

// Add inserts or refreshes a contact in the routing table.
func (rt *RoutingTable) Add(c Contact) {
	if c.Address.IP == nil || c.Address.Port == 0 {
		return
	}
	id := c.GetNodeID()
	if id == rt.selfID {
		return
	}
	dist := XORDistance(rt.selfID, id)
	idx := bucketIndex(dist)

	rt.mu.Lock()
	defer rt.mu.Unlock()

	bucket := rt.buckets[idx]
	now := time.Now()
	for i, e := range bucket {
		if e.nodeID == id || (e.contact.Address.Port == c.Address.Port && e.contact.Address.IP.Equal(c.Address.IP)) {
			// Move to tail (most recently seen).
			bucket = append(bucket[:i], bucket[i+1:]...)
			bucket = append(bucket, routingEntry{contact: c, nodeID: id, lastSeen: now})
			rt.buckets[idx] = bucket
			return
		}
	}
	if len(bucket) < rt.k {
		rt.buckets[idx] = append(bucket, routingEntry{contact: c, nodeID: id, lastSeen: now})
	} else {
		// Evict oldest seen contact to keep table fresh for lightweight SDK.
		bucket = append(bucket[1:], routingEntry{contact: c, nodeID: id, lastSeen: now})
		rt.buckets[idx] = bucket
	}
}

// Closest returns up to limit contacts closest by XOR distance to target.
func (rt *RoutingTable) Closest(target [20]byte, limit int) []Contact {
	if limit <= 0 {
		limit = rt.k
	}
	rt.mu.RLock()
	var all []routingEntry
	for _, b := range rt.buckets {
		all = append(all, b...)
	}
	rt.mu.RUnlock()

	sort.Slice(all, func(i, j int) bool {
		di := XORDistance(all[i].nodeID, target)
		dj := XORDistance(all[j].nodeID, target)
		return CompareDistance(di, dj) < 0
	})
	if len(all) > limit {
		all = all[:limit]
	}
	out := make([]Contact, len(all))
	for i, e := range all {
		out[i] = e.contact
	}
	return out
}

// Size returns total contacts currently stored.
func (rt *RoutingTable) Size() int {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	n := 0
	for _, b := range rt.buckets {
		n += len(b)
	}
	return n
}

// All returns a snapshot of all contacts.
func (rt *RoutingTable) All() []Contact {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	var out []Contact
	for _, b := range rt.buckets {
		for _, e := range b {
			out = append(out, e.contact)
		}
	}
	return out
}
