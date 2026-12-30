# Reverse Engineering Notes: BiglyBT Decentralized Community Chat (`azmsgsync` + `BuddyPluginBeta`)

## 1. Channel Naming & Key Derivation
- `Constants.APP_NAME` = `"BiglyBT"`
- Built-in public channels:
  - `LEGACY_COMMUNITY_CHAT_KEY` = `"General: Help"`
  - `COMMUNITY_CHAT_KEY` = `"BiglyBT: General: Help"`
  - `LEGACY_ANNOUNCE_CHAT_KEY` = `"General: Announce"`
  - `ANNOUNCE_CHAT_KEY` = `"BiglyBT: General: Announce"`
  - `BETA_CHAT_KEY` = `"BiglyBT: Beta: Chat"`
  - Country: `"BiglyBT: Country: <CC>"`
  - Language: `"BiglyBT: Language: <lang>"`
  - Per-torrent (`BuddyPluginUtils.getChatKey(Torrent)`): `"Download: <torrent_name> {<INFOHASH_HEX>}"` (uppercase 40-char hex, null for private torrents)
  - Tracker: `"Tracker: <host_suffix>"`
  - Managed: `"<base_key>[pk=<BASE32_PUBKEY>]"`
  - Read-only: `"<base_key>[pk=<BASE32_PUBKEY>&ro=1]"`
  - Private 1:1: random 16 bytes
- `HANDLER_BASE_KEY` = `"com.vuze.plugins.azmsgsync.MsgSyncHandler"`
  - `HANDLER_BASE_KEY_BYTES` = `SHA1(HANDLER_BASE_KEY)` = `d436931dfa3b4cfd58c33493cf866fb4507d034c`
- `dht_listen_key` (== `dht_call_key`) = `SHA1(user_key) XOR HANDLER_BASE_KEY_BYTES` (20 bytes)
- `peek_xfer_key` = `dht_listen_key` with `byte[1] ^= 0x01`
- `GENERAL_SECRET_RAND` = `77 9a b8 fd e4 40 93 8d 58 ad f5 d4 a1 1b e1 a8` (16 bytes)
- `general_secret` (16 bytes AES-128 key): `gs = bytearray(GENERAL_SECRET_RAND); for i,b in enumerate(user_key): gs[i%16] ^= b; return SHA1(gs)[:16]`
- Test vectors:
  - `"BiglyBT: General: Help"`: listen=`ca96a995fb8c9f0524ee1e0f3100eedd6792e6ed`, peek=`ca97a995fb8c9f0524ee1e0f3100eedd6792e6ed`, secret=`5486c483a44d935fc80568ecdb671cb4`
  - `"General: Help"`: listen=`dfd0e6e1a179a786c2a6a6ed0af702fdbd9531f5`, peek=`dfd1e6e1a179a786c2a6a6ed0af702fdbd9531f5`, secret=`b89f28a2e65166b69149b3363f397fab`
  - `"BiglyBT: General: Announce"`: listen=`6cfcb4795d7f1a5d19a1688cee31b5be7e455e2a`, peek=`6cfdb4795d7f1a5d19a1688cee31b5be7e455e2a`, secret=`4d280f4fbcac7fcc2f654dcd0479f4b1`
  - `"BiglyBT: Beta: Chat"`: listen=`e6b49e17aab005d79a14e71495334f38b239d668`, peek=`e6b59e17aab005d79a14e71495334f38b239d668`, secret=`c9ce5b1301ef0487c12435915be3c6f6`

## 2. Peer Discovery & DDB Registration
- Application key: `dht_listen_key`; wire FIND_VALUE/STORE key: `SHA1(dht_listen_key)` (20 bytes), flags `FLAG_SINGLE_VALUE = 0x0000`
- Lookup: `dht.get(dht_listen_key, ..., max_values=32, timeout=60000ms)`. Values are Bencoded `{"u": <8-byte node UID>}`
- Registration: `dht.put(dht_listen_key, BEncoder.encode({"u": my_uid}), FLAG_SINGLE_VALUE)` if not diversified.
- Contact map format (`"k"`, `"c"`, `"z"`): `{"v": <int proto_ver>, "p": <int port>, "a": <4B IPv4 or 16B IPv6>}` (or `"h": <hostname>`).

## 3. Transport & RPC Wire Protocol
- `DHTUDPPacketData` transfer handler keys: `dht_listen_key` (sync/DH via `call()`), `peek_xfer_key` (peek via `read()`).
- Protocol version: `VERSION = 5`, `MIN_VERSION = 4`.
- Outer encryption:
  - Public/general/DH/peek: `AES-128-CBC/PKCS5Padding` with `general_secret`, wire = `IV(16B) || ciphertext`.
  - Private 1:1 after STS: `AES-192-CBC/PKCS5Padding` with `fixSecret(ecdh_secret)` (24 bytes), wire = `IV(16B) || ciphertext`.
- RPC types (`"t"`): `RT_SYNC_REQUEST=0`, `RT_SYNC_REPLY=1`, `RT_DH_REQUEST=2`, `RT_DH_REPLY=3`.
- Status (`"s"`): `STATUS_OK=1`, `STATUS_LOOPBACK=2`.
- `RT_SYNC_REQUEST`: `{"v": 5, "t": 0, "u": <8B uid>, "q": <6B req_id>, "b": <bloom_dict>, "r": <8B salt>, "m": <int msg_count>, "p": <int new_msg_count>, "o": <opt oldest_age>, "z": <opt rendezvous>}`
- `RT_SYNC_REPLY`: `{"t": 1, "s": 1|2, "m": [<msg_dict>...], "z": <opt gzip(bencode({"m":...}))>, "x": <opt more_to_come>, "n": {"u": <8B>, "c": <contact_map>}}`
- Message dict: `{"u": <8B uid>, "i": <8B msg_id>, "c": <bytes <=600>, "$": <opt control>, "s": <DER ECDSA-SHA1 sig>, "a": <int age_secs>, "h": <0..80B gossip history>, "p": <opt 49B uncompressed EC pubkey>, "k": <opt contact_map>}`
- Peek RPC: Request `{"r": <16B rand>, "k": <20B peek_xfer_key>}`, Reply `{"t": total, "l": live, "e": estimate, "m": msg_count, "s": <opt last_sig>, "p": <opt last_pk>}`.
- Known message Bloom input: copy the full DER signature, XOR bytes 0–7 with the request salt, then hash the entire result.
- Conversation ID: the first 12 unmodified signature bytes. The next normal channel message uses this ID in `pre` regardless of author. Merge linked branches across batches, ordering heads by sequence and falling back to estimated time.
- `BloomFilterAddOnly`: `{"_impl": ".BloomFilterAddOnly", "_max": <odd int >=65>, "_count": <int>, "map": <bytes>}`. Hash uses signed 32-bit int: `res = 0x51f7ac81; for b in data: res = int32(res*191 + (b&0xff))`, 5 hashes: `v`, `v*v`, `v*2+51`, `v*3+145`, `v*5+216`, index = `abs(c_rem(h, _max))`.

## 4. Cryptography & Signatures
- Curve: `prime192v2` (X9.62 192-bit prime curve), uncompressed pubkey `0x04 || X(24B) || Y(24B)` (49 bytes).
- Signature: `SHA1withECDSA` (ASN.1 DER) over `node_uid(8B) || message_id(8B) || content || (control if present)`.
- Global ban control (`"$"`): `{"t": 0, "o": 0|1, "k": <pk>, "s": <MD5withRSA sig over UTF8(Base32(k))>}`.

## 5. Application Payload (`BuddyPluginBeta`)
- Inside `"c"` (<= 600 bytes): `{"msg": <UTF-8>, "nick": <UTF-8>, "pre": <opt 12B prev_sig_prefix>, "seq": <opt int>, "f": <opt flags_dict>, "f_pk": <opt bytes>, "zo": <opt int>}`.
- Flags `"f"`: `"s"` (0=normal, 1=quit), `"o"` (0=user, 1=ratings, 2=seed_req, 3=subs, 4=search), `"f"` (0/1 flash), `"t"` (0=normal, 1=/me).
- Limits: `MAX_MESSAGES=128`, `MAX_DELETED_MESSAGES=128`, `MAX_NODES=128`, `MAX_MESSAGE_SIZE=600`, `MAX_MESSSAGE_REPLY_SIZE=4096`.

## Interoperability checks

- Use public key bytes [8, 11) as uppercase hex for a missing nickname.
- Include the author's signing key and UDP contact for first contact.
- Keep one connection ID across fragments of each write. Check the reverse write separately from its byte acknowledgement.
- Reserve the 4096-byte content budget before compression and advertise skipped messages in `x`.
