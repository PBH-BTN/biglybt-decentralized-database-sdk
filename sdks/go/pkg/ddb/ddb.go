package ddb

import (
	"crypto/sha1"
	"time"

	"biglybt-sdk/pkg/azdht"
)

// Client provides the high-level BiglyBT Decentralized Distributed Database (DDB) API.
type Client struct {
	Node    *azdht.Node
	Timeout time.Duration
}

// NewClient wraps an AzDHT node with a DDB client.
func NewClient(node *azdht.Node) *Client {
	return &Client{
		Node:    node,
		Timeout: 5 * time.Second,
	}
}

// EncodeKey hashes rawKey using SHA-1 (DHTControlImpl.encodeKey default).
func EncodeKey(rawKey []byte) [20]byte {
	return sha1.Sum(rawKey)
}

// Put stores value under SHA-1(rawKey) with the given DHT flags.
func (c *Client) Put(rawKey []byte, value []byte, flags uint16) (int, error) {
	k := EncodeKey(rawKey)
	return c.Node.PutValue(k, value, flags, c.Timeout)
}

// PutRaw stores value under a pre-hashed 20-byte DHT key.
func (c *Client) PutRaw(key [20]byte, value []byte, flags uint16) (int, error) {
	return c.Node.PutValue(key, value, flags, c.Timeout)
}

// Get retrieves values stored under SHA-1(rawKey).
func (c *Client) Get(rawKey []byte, flags uint16, maxValues int) ([]azdht.TransportValue, uint8, error) {
	k := EncodeKey(rawKey)
	return c.Node.GetValues(k, flags, maxValues, c.Timeout)
}

// GetRaw retrieves values stored under a pre-hashed 20-byte DHT key.
func (c *Client) GetRaw(key [20]byte, flags uint16, maxValues int) ([]azdht.TransportValue, uint8, error) {
	return c.Node.GetValues(key, flags, maxValues, c.Timeout)
}
