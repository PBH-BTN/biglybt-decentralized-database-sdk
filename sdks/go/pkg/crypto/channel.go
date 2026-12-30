package crypto

import "crypto/sha1"

// Fixed azmsgsync key derivation constants from bep_biglybt_msgsync.rst.
const (
	HandlerBaseKey = "com.vuze.plugins.azmsgsync.MsgSyncHandler"

	LegacyCommunityChatKey = "General: Help"
	CommunityChatKey       = "BiglyBT: General: Help"
	LegacyAnnounceChatKey  = "General: Announce"
	AnnounceChatKey        = "BiglyBT: General: Announce"
	BetaChatKey            = "BiglyBT: Beta: Chat"
)

// HandlerBaseKeyBytes is SHA1("com.vuze.plugins.azmsgsync.MsgSyncHandler").
var HandlerBaseKeyBytes = [20]byte{
	0xd4, 0x36, 0x93, 0x1d, 0xfa, 0x3b, 0x4c, 0xfd, 0x58, 0xc3,
	0x34, 0x93, 0xcf, 0x86, 0x6f, 0xb4, 0x50, 0x7d, 0x03, 0x4c,
}

// GeneralSecretRand is the fixed 16-byte seed used to derive channel AES-128 keys.
var GeneralSecretRand = [16]byte{
	0x77, 0x9a, 0xb8, 0xfd, 0xe4, 0x40, 0x93, 0x8d,
	0x58, 0xad, 0xf5, 0xd4, 0xa1, 0x1b, 0xe1, 0xa8,
}

// ChannelKeys holds the derived DHT and encryption keys for an azmsgsync channel.
type ChannelKeys struct {
	UserKey       []byte
	DHTListenKey  [20]byte
	DHTCallKey    [20]byte
	PeekXferKey   [20]byte
	GeneralSecret [16]byte
}

// DeriveChannelKeys derives dht_listen_key, dht_call_key, peek_xfer_key, and
// general_secret for the given user_key bytes per bep_biglybt_msgsync.rst.
func DeriveChannelKeys(userKey []byte) ChannelKeys {
	var k ChannelKeys
	k.UserKey = make([]byte, len(userKey))
	copy(k.UserKey, userKey)

	uh := sha1.Sum(userKey)
	for i := 0; i < 20; i++ {
		k.DHTListenKey[i] = uh[i] ^ HandlerBaseKeyBytes[i]
	}
	k.DHTCallKey = k.DHTListenKey
	k.PeekXferKey = k.DHTListenKey
	k.PeekXferKey[1] ^= 0x01

	gs := GeneralSecretRand
	for i := 0; i < len(userKey); i++ {
		gs[i%16] ^= userKey[i]
	}
	gh := sha1.Sum(gs[:])
	copy(k.GeneralSecret[:], gh[:16])

	return k
}
