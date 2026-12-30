package azdht

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
)

// ComputeNodeID computes the 20-byte SHA-1 Node ID for the given IP, port,
// and protocol version per DHTUDPUtils.getNodeID in bep_biglybt_ddb.rst.
func ComputeNodeID(ip net.IP, port int, proto uint8) [20]byte {
	var key string
	v4 := ip.To4()
	if proto >= ProtocolVersionRestrictID3 && v4 != nil {
		const (
			k2 uint64 = 2500
			k3 uint64 = 50
			k4 uint64 = 5
		)
		res := uint64(port) % k4
		res = ((uint64(v4[3]) << 8) | res) % k3
		res = ((uint64(v4[2]) << 16) | res) % k2
		res = (uint64(v4[1]) << 24) | res
		res = (uint64(v4[0]) << 32) | res
		key = fmt.Sprintf("%d", res)
	} else if (proto >= ProtocolVersionRestrictID3 && ip != nil && v4 == nil) || proto >= ProtocolVersionRestrictPorts2 {
		key = fmt.Sprintf("%s:%d", ip.String(), port%8)
	} else if proto >= ProtocolVersionRestrictPorts {
		key = fmt.Sprintf("%s:%d", ip.String(), port%1999)
	} else {
		key = fmt.Sprintf("%s:%d", ip.String(), port)
	}
	return sha1.Sum([]byte(key))
}

// ComputeIPv6SeedHackNodeID computes SHA-1("IPv6SeedHack").
func ComputeIPv6SeedHackNodeID() [20]byte {
	return sha1.Sum([]byte("IPv6SeedHack"))
}

// SpoofGuard generates and validates MD5-based anti-spoofing tokens.
type SpoofGuard struct {
	key [16]byte
}

// NewSpoofGuard initializes a SpoofGuard with a random 16-byte secret key.
func NewSpoofGuard() *SpoofGuard {
	sg := &SpoofGuard{}
	_, _ = rand.Read(sg.key[:])
	return sg
}

// NewSpoofGuardWithKey creates a SpoofGuard with an explicit 16-byte key (for tests).
func NewSpoofGuardWithKey(key [16]byte) *SpoofGuard {
	return &SpoofGuard{key: key}
}

// RandomIDType1 computes the on-wire int32 anti-spoof token for an IP address.
func (sg *SpoofGuard) RandomIDType1(ip net.IP) int32 {
	var dataIn [16]byte
	copy(dataIn[:], sg.key[:])
	var ipBytes []byte
	if v4 := ip.To4(); v4 != nil {
		ipBytes = v4
	} else if ip != nil {
		ipBytes = ip.To16()
	}
	n := len(ipBytes)
	if n > 16 {
		n = 16
	}
	for i := 0; i < n; i++ {
		dataIn[i] ^= ipBytes[i]
	}
	sum := md5.Sum(dataIn[:])
	return int32(binary.BigEndian.Uint32(sum[:4]))
}

// VerifyRandomIDType1 checks whether token matches the sender IP.
func (sg *SpoofGuard) VerifyRandomIDType1(ip net.IP, token int32) bool {
	return sg.RandomIDType1(ip) == token
}

// RandomIDType2 computes the internal 8-byte token for a contact Node ID.
func (sg *SpoofGuard) RandomIDType2(nodeID [20]byte) [8]byte {
	var dataIn [16]byte
	copy(dataIn[:], sg.key[:])
	for i := 0; i < 16; i++ {
		dataIn[i] ^= nodeID[i]
	}
	sum := md5.Sum(dataIn[:])
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

// NewConnectionID returns a random 64-bit connection ID with MSB forced to 1.
func NewConnectionID() int64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint64(b[:]) | 0x8000000000000000
	return int64(v)
}

// XORDistance computes a XOR b (20-byte Kademlia distance).
func XORDistance(a, b [20]byte) [20]byte {
	var d [20]byte
	for i := 0; i < 20; i++ {
		d[i] = a[i] ^ b[i]
	}
	return d
}

// CompareDistance compares two 20-byte XOR distances lexicographically.
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareDistance(a, b [20]byte) int {
	for i := 0; i < 20; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}
