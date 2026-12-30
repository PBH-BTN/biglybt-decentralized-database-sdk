:BEP: 9002
:Title: BiglyBT Decentralized Community Chat Protocol (azmsgsync + BuddyPluginBeta)
:Version: $Revision$
:Last-Modified: $Date$
:Author: Reverse-Engineered Specification from BiglyBT & BiglyBT-plugin-azmsgsync
:Status: Draft
:Type: Standards Track
:Created: 2026-12-30
:Post-History:

Abstract
========

This BEP specifies the complete wire protocol, cryptographic primitives, key
derivation formulas, Bloom-filter gossip synchronization, Station-to-Station
(STS) private channel handshake, global ban control messages, and application
layer payload encoding used by BiglyBT's decentralized community chat system
(``azmsgsync`` plugin and ``BuddyPluginBeta``). It is self-contained and
sufficient for third-party implementations in Java, Go, Rust, or C++ to
interoperate directly with live BiglyBT chat nodes.

Terminology
===========

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be
interpreted as described in RFC 2119.

All multi-byte integers outside Bencode are encoded in big-endian (network)
byte order unless explicitly stated otherwise. Bencoded integers are signed
decimal ASCII integers delimited by ``i...e``.

Protocol Overview & Constants
=============================

The chat stack consists of two layers:

1. **Synchronization Layer (``azmsgsync``)**: Runs over the BiglyBT
   Distributed Database (DDB) / Kademlia DHT using ``DHTUDPPacketData``
   transfer handlers.
2. **Application Layer (``BuddyPluginBeta``)**: Encodes human-readable chat
   messages, nicknames, flags, causal chain metadata, and timezone offsets
   inside the synchronization message ``"c"`` field.

Core protocol constants:

* ``VERSION`` = ``5``
* ``MIN_VERSION`` = ``4``
* ``MAX_MESSAGES`` = ``128``
* ``MAX_DELETED_MESSAGES`` = ``128``
* ``MAX_NODES`` = ``128``
* ``MAX_MESSAGE_SIZE`` = ``600`` bytes (increased from 350 at version 3)
* ``MAX_MESSSAGE_REPLY_SIZE`` = ``4096`` bytes (``4 * 1024``)
* ``DHT FLAG_SINGLE_VALUE`` = ``0x0000``

Channel Naming & Key Derivation
===============================

Channel ``user_key`` Conventions
--------------------------------

The channel identifier ``user_key`` is a UTF-8 byte sequence (except for
private 1:1 channels, which use 16 random bytes). Standard channel names use
``Constants.APP_NAME`` = ``"BiglyBT"``:

* ``LEGACY_COMMUNITY_CHAT_KEY``: ``"General: Help"``
* ``COMMUNITY_CHAT_KEY``: ``"BiglyBT: General: Help"``
* ``LEGACY_ANNOUNCE_CHAT_KEY``: ``"General: Announce"``
* ``ANNOUNCE_CHAT_KEY``: ``"BiglyBT: General: Announce"``
* ``BETA_CHAT_KEY``: ``"BiglyBT: Beta: Chat"``
* Country channel: ``"BiglyBT: Country: <CC>"``
* Language channel: ``"BiglyBT: Language: <lang>"``
* Per-torrent channel: ``"Download: <torrent_name> {<INFOHASH_HEX>}"``
  (40-character uppercase hex SHA-1 infohash; disabled / ``null`` for private
  torrents)
* Tracker channel: ``"Tracker: <host_suffix>"``
* Managed channel: ``"<base_key>[pk=<BASE32_PUBKEY>]"``
* Read-only channel: ``"<base_key>[pk=<BASE32_PUBKEY>&ro=1]"``
* Private 1:1 channel: 16 cryptographically random bytes

Derivation Formulas
-------------------

Define the fixed namespace key:

::

    HANDLER_BASE_KEY       = "com.vuze.plugins.azmsgsync.MsgSyncHandler"
    HANDLER_BASE_KEY_BYTES = SHA1(HANDLER_BASE_KEY)
                           = d436931dfa3b4cfd58c33493cf866fb4507d034c

Given ``user_key`` (raw bytes), implementations MUST derive:

::

    dht_listen_key = SHA1(user_key) XOR HANDLER_BASE_KEY_BYTES   (20 bytes)
    dht_call_key   = dht_listen_key                              (20 bytes)
    peek_xfer_key  = copy(dht_listen_key); peek_xfer_key[1] ^= 0x01

Define the fixed secret seed:

::

    GENERAL_SECRET_RAND = 77 9a b8 fd e4 40 93 8d 58 ad f5 d4 a1 1b e1 a8

The 16-byte AES-128 key ``general_secret`` MUST be derived as:

::

    gs = copy(GENERAL_SECRET_RAND)
    for i in 0 .. len(user_key) - 1:
        gs[i mod 16] ^= user_key[i]
    general_secret = SHA1(gs)[0:16]   (first 16 bytes)

Test Vectors
------------

==============================  ============================================  ============================================  ====================================
``user_key``                    ``dht_listen_key`` (20B hex)                  ``peek_xfer_key`` (20B hex)                   ``general_secret`` (16B hex)
==============================  ============================================  ============================================  ====================================
``BiglyBT: General: Help``      ``ca96a995fb8c9f0524ee1e0f3100eedd6792e6ed``  ``ca97a995fb8c9f0524ee1e0f3100eedd6792e6ed``  ``5486c483a44d935fc80568ecdb671cb4``
``General: Help``               ``dfd0e6e1a179a786c2a6a6ed0af702fdbd9531f5``  ``dfd1e6e1a179a786c2a6a6ed0af702fdbd9531f5``  ``b89f28a2e65166b69149b3363f397fab``
``BiglyBT: General: Announce``  ``6cfcb4795d7f1a5d19a1688cee31b5be7e455e2a``  ``6cfdb4795d7f1a5d19a1688cee31b5be7e455e2a``  ``4d280f4fbcac7fcc2f654dcd0479f4b1``
``BiglyBT: Beta: Chat``         ``e6b49e17aab005d79a14e71495334f38b239d668``  ``e6b59e17aab005d79a14e71495334f38b239d668``  ``c9ce5b1301ef0487c12435915be3c6f6``
==============================  ============================================  ============================================  ====================================

Peer Discovery & DHT Registration
=================================

The DHT API takes the application key ``dht_listen_key``. The routing key
on the wire for ``STORE`` and ``FIND_VALUE`` is ``SHA1(dht_listen_key)``.
Apply this hash once when using a raw routing-key API. For synchronization,
``ACT_DATA`` uses the original ``dht_listen_key`` as its ``transfer_key``
and a separate random ``key`` for each call.

* **Registration**: If ``dht_listen_key`` is not diversified, a node puts
  ``bencode({"u": my_uid})`` under key ``dht_listen_key`` with
  ``FLAG_SINGLE_VALUE = 0x0000``, where ``my_uid`` is an 8-byte node UID.
* **Lookup**: Nodes call ``dht.get(dht_listen_key, ..., max_values=32,
  timeout=60000ms)``. Each value decodes to ``{"u": <8-byte node UID>}``.
* **Contact Map Format** (used in message ``"k"``, reply node suggestion
  ``"n"."c"``, and rendezvous ``"z"``):

::

    {
        "v": <int protocol_version>,
        "p": <int UDP port>,
        "a": <4-byte IPv4 or 16-byte IPv6 raw address>  // OR
        "h": <UTF-8 hostname>
    }

Cryptography & Identity
=======================

Elliptic Curve: ``prime192v2`` (OID ``1.2.840.10045.3.1.2``)
------------------------------------------------------------

BiglyBT uses the X9.62 192-bit prime curve ``prime192v2``
(``y^2 = x^3 + a*x + b (mod p)``). Because many non-Java cryptographic
libraries (e.g., Go stdlib, RustCrypto defaults, OpenSSL 3 default providers)
omit ``prime192v2``, implementations MUST use the exact domain parameters
verified from BiglyBT's ``X962NamedCurves.java``:

::

    OID          = 1.2.840.10045.3.1.2
    p            = 0xfffffffffffffffffffffffffffffffeffffffffffffffff
                   (decimal: 6277101735386680763835789423207666416083908700390324961279)
    a            = 0xfffffffffffffffffffffffffffffffefffffffffffffffc  (p - 3)
    b            = 0xcc22d6dfb95c6b25e49c0d6364a4e5980c393aa21668d953
    G_compressed = 0x03eea2bae7e1497842f2de7769cfe9c989c072ad696f48034a
    Gx           = 0xeea2bae7e1497842f2de7769cfe9c989c072ad696f48034a
    Gy           = 0x6574d11d69b6ec7a672bb82a083df2f2b0847de970b2de15
    n            = 0xfffffffffffffffffffffffe5fb1a724dc80418648d8dd31
    h            = 1
    seed         = 31a92ee2029fd10d901b113e990710f0d21ac6b6

Note: BiglyBT's ``X962NamedCurves.java`` explicitly corrects a historical
BouncyCastle typo in ``n`` (``F -> E`` at byte 11); the value above satisfies
``n * G = O``.

* **Public Key Wire Format**: Uncompressed X9.62 point
  ``0x04 || X(24 bytes) || Y(24 bytes)`` (49 bytes total).
* **Message Signature**: ``SHA1withECDSA`` encoded as ASN.1 DER over the
  concatenation:

::

    node_uid(8B) || message_id(8B) || content_bytes || (control_bytes if "$" present)

Symmetric Encryption Framing
----------------------------

All RPC payloads sent over ``DHTUDPPacketData`` transfer handlers use CBC mode
with PKCS#5/PKCS#7 padding and a random 16-byte IV prepended to the ciphertext:

::

    wire_payload = IV(16 bytes) || AES-CBC-PKCS7(key, IV, plaintext)

* **Public / General / DH / Peek RPCs**: ``AES-128-CBC`` using 16-byte
  ``general_secret``.
* **Private 1:1 Chat (post-STS)**: ``AES-192-CBC`` using 24-byte
  ``fixSecret(ecdh_secret)`` defined as:

::

    AES_BYTES = 24
    function fixSecret(secret):
        if len(secret) == 24:
            return secret
        if len(secret) < 24:
            return secret || zeros(24 - len(secret))
        return secret[len(secret) - 24 : len(secret)]

Bloom Filter Wire Format & Hash Algorithm
=========================================

``BloomFilterAddOnly`` is Bencoded as:

::

    {
        "_impl":  ".BloomFilterAddOnly",
        "_max":   <odd integer >= 65>,
        "_count": <integer count of inserted items>,
        "map":    <byte string of length (_max + 7) / 8>
    }

For a known message, copy the full DER signature ``s`` and XOR the first
eight bytes with the corresponding bytes of the request salt ``r``. Insert
the resulting full byte string into the filter. The responder performs
the same transformation before testing membership. The signed message ID
``i`` and the conversation reference ``pre`` have separate roles.

Bits are packed **LSB-first** within each byte: bit ``index`` is stored at
``(map[index / 8] >> (index % 8)) & 0x01``.

Hash computation uses **signed 32-bit two's-complement arithmetic** (exact
Java ``int`` wraparound and ``%`` remainder semantics):

::

    function hash_base(data):
        int32 res = 0x51f7ac81
        for b in data:
            res = int32(res * 191 + (b & 0xff))
        return res

    v = hash_base(data)
    hashes = [
        v,
        int32(v * v),
        int32(v * 2 + 51),
        int32(v * 3 + 145),
        int32(v * 5 + 216),
    ]
    for h in hashes:
        index = abs(c_rem(h, _max))   // c_rem preserves dividend sign
        set_bit(map, index)

RPC Wire Schemas
================

All RPC types are transferred via ``DHTUDPPacketData`` ``call()`` on
``dht_listen_key``, except Peek which uses ``read()`` on ``peek_xfer_key``.

RPC type codes (``"t"``):

* ``RT_SYNC_REQUEST = 0``
* ``RT_SYNC_REPLY   = 1``
* ``RT_DH_REQUEST   = 2``
* ``RT_DH_REPLY     = 3``

Status codes (``"s"``):

* ``STATUS_OK       = 1``
* ``STATUS_LOOPBACK = 2``

``RT_SYNC_REQUEST`` (``"t": 0``)
--------------------------------

::

    {
        "v": 5,                        // int, protocol version (MIN_VERSION=4)
        "t": 0,                        // int, RT_SYNC_REQUEST
        "u": <8-byte node_uid>,        // sender node UID
        "q": <6-byte req_id>,          // request correlation ID
        "b": <BloomFilterAddOnly>,     // Bloom filter including salted signatures
        "r": <8-byte salt>,            // bloom filter salt
        "m": <int msg_count>,          // number of active messages held
        "p": <int new_msg_count>,      // new message count (>128 triggers history)
        "o": <int oldest_age>,         // OPTIONAL: age in seconds of oldest message
        "z": <contact_map>             // OPTIONAL: NAT rendezvous metadata
    }

``RT_SYNC_REPLY`` (``"t": 1``)
------------------------------

::

    {
        "t": 1,                        // int, RT_SYNC_REPLY
        "s": 1 | 2,                    // STATUS_OK or STATUS_LOOPBACK
        "m": [<msg_dict>, ...],        // list of message dicts
        "z": <bytes>,                  // OPTIONAL: gzip(bencode({"m": [<msg_dict>...]}))
        "x": <int>,                    // OPTIONAL: non-zero if more messages remain
        "n": {                         // peer suggestion for gossip topology
            "u": <8-byte node_uid>,
            "c": <contact_map>
        }
    }

Message Dict (``<msg_dict>``)
-----------------------------

::

    {
        "u": <8-byte node_uid>,        // author node UID
        "i": <8-byte msg_id>,          // unique message ID
        "c": <bytes <= 600>,           // application payload (BuddyPluginBeta)
        "$": <control_dict>,           // OPTIONAL: control message (e.g. global ban)
        "s": <bytes>,                  // ASN.1 DER SHA1withECDSA signature
        "a": <int age_secs>,           // message age in seconds
        "h": <0..80 bytes>,            // gossip history bytes
        "p": <49-byte EC pubkey>,      // OPTIONAL: uncompressed prime192v2 pubkey
        "k": <contact_map>             // OPTIONAL: author contact map
    }

For an unknown author, include both ``p`` and ``k`` so that BiglyBT can
associate the signing key with a contact. For a local post use the
advertised UDP endpoint on the responding transport. Contact fields
``a``, ``p`` and ``v`` carry the raw IP address (4 or 16 bytes), UDP port
and DHT protocol version respectively. Preserve the author's contact
when forwarding a message.

If ``p`` is omitted, a receiver can reuse a previously verified public key
for the same ``u`` and verify the individual message signature. The age
``a`` is relative to synchronization time. Estimate creation time by
subtracting this many seconds from the first receipt time.

``RT_DH_REQUEST`` / ``RT_DH_REPLY`` (STS Handshake)
---------------------------------------------------

Initiator round 1 (``RT_DH_REQUEST``):

::

    {
        "v": 5,
        "t": 2,                        // RT_DH_REQUEST
        "i": <8-byte act_id>,          // session correlation ID
        "u": <user_key>,               // channel user_key bytes
        "k": <sts_keys_blob>           // STS keys message
    }

Responder reply (``RT_DH_REPLY``):

::

    {
        "t": 3,                        // RT_DH_REPLY
        "s": 1 | 2,                    // STATUS_OK or STATUS_LOOPBACK
        "k": <sts_keys_blob>,          // responder STS keys message
        "a": <sts_auth_blob>,          // responder STS auth message
        "error": <UTF-8 bytes>         // OPTIONAL: present on error/rate-limit
    }

Initiator round 2 (``RT_DH_REQUEST``): same map with ``"k"`` removed and
``"a": <sts_auth_blob>`` added.

STS Binary Blob Format (``CryptoSTSEngineImpl``, ``VERSION = 1``):

* ``sts_keys_blob``:
  ``u8(1) || u16be_len(id_pk) || id_pk || u16be_len(eph_pk) || eph_pk ||
  u16be_len(sig) || sig || u16be_len(pad) || pad``
  where ``sig = SHA1withECDSA_DER(id_pk || eph_pk)`` and ``pad`` is 0..31 random
  bytes.
* ``sts_auth_blob``:
  ``u8(1) || u16be_len(iv) || iv || u16be_len(sig) || sig``
  where ``iv`` is 20..51 random bytes and
  ``sig = SHA1withECDSA_DER(iv || raw_ecdh_shared_secret)``.

Rate limits enforced by responder: per-IP Bloom filter count ``> 8`` returns
``"Connection refused - address overloaded"``; concurrent active handshakes
``> 16`` returns ``"Connection refused - peer overloaded"``.

Peek RPC (``peek_xfer_key``)
----------------------------

Request:

::

    {
        "r": <16-byte random>,
        "k": <20-byte peek_xfer_key>
    }

Reply:

::

    {
        "t": <int total_nodes>,
        "l": <int live_nodes>,
        "e": <int estimated_nodes>,
        "m": <int msg_count>,
        "s": <bytes>,                  // OPTIONAL: last message signature
        "p": <bytes>                   // OPTIONAL: last message public key
    }

Global Ban Control Payload (``"$"``)
====================================

A message dict MAY include a control dictionary ``"$"`` to issue or revoke a
global ban:

::

    {
        "t": 0,                        // control type: 0 = global ban
        "o": 0 | 1,                    // 0 = add ban, 1 = remove ban
        "k": <49-byte EC pubkey>,      // target node public key
        "s": <bytes>                   // MD5withRSA signature over UTF-8(Base32(k))
    }

Implementations MUST verify ``"s"`` using the embedded BiglyBT RSA-1024 public
key from ``AEVerifier.java``:

::

    exponent (e) = 0x10001  (65537)
    modulus  (n) = 0x9fdb0ce824917c111618b0a33b8596a7c259a8949a0e364c83efe10cc3e3914f
                     17623bda9ad294a7a9477c2a9435a5dc9d0341e64aec419c4cbc90e5a13e25d3
                     a51b6b8d2ccc9e2836e2322e3aede99344bc18548e3d2af4b5a37104881b87e6
                     f98510b973ad76b8fee3db7e2598dec9d02b6a7fd4481f58c453a86e71b07a79
                     f04924355ef64df7f478a37268ab44688c66aa8bdbe1991a8254fdbf2dfa64d3

``BuddyPluginBeta`` Application Payload
=======================================

The ``"c"`` field of a chat message dict contains a Bencoded dictionary
(total encoded length MUST be ``<= 600`` bytes):

::

    {
        "msg":  <UTF-8 bytes>,         // message text
        "nick": <UTF-8 bytes>,         // sender nickname
        "pre":  <bytes>,               // OPTIONAL: first 12 bytes of the previous channel message signature
        "seq":  <int>,                 // OPTIONAL: channel sequence, accounting for missing numbers
        "f": {                         // OPTIONAL: flags dict
            "s": 0 | 1,                // 0 = normal, 1 = quit
            "o": 0 | 1 | 2 | 3 | 4,    // 0=user, 1=ratings, 2=seed_req, 3=subs, 4=search
            "f": 0 | 1,                // flash indicator
            "t": 0 | 1                 // 0 = normal text, 1 = /me action
        },
        "f_pk": <bytes>,               // OPTIONAL: Base32-decoded friend public key
        "zo":   <int>                  // OPTIONAL: sender timezone offset in SIGNED SECONDS
    }

``"zo"`` is included only on public network channels
(``AENetworkClassifier.AT_PUBLIC``) and equals ``ZoneOffset.getTotalSeconds()``
(e.g., ``32400`` for UTC+09:00, ``-18000`` for UTC-05:00).

Conversation ordering
---------------------

Use the first 12 bytes of the signature as the application identity of
a message. A new message references the last normal message in the ordered
channel history, including messages by other authors. Omit ``pre`` and
``seq`` when there is no predecessor. Otherwise advance the last positive
sequence by one plus the number of intervening unnumbered messages.
With no positive sequence, use one plus the number of preceding messages.

Rebuild links across batches when missing ancestors arrive. Emit each
parent before its children. Merge branch heads by sequence, then estimated
creation time, then local arrival order. If either head has no predecessor
reference and a zero sequence, use time and arrival order directly.
Handle cycles without recursing indefinitely. The SDKs also accept old
eight-byte references to ``i`` when reading earlier SDK messages.

Publishing a message
--------------------

Keep a signed post available for peers to pull. A sync request advertises
the active history count in ``m`` from the same snapshot as the Bloom filter.
The SDKs set request ``p`` to zero. A peer that suspects it lacks messages
can schedule a reverse sync. The original request carries no post body.

In a sync reply the SDKs offer missing local posts newest first, then
other missing history. Budget 4096 bytes across message contents and
encoded control dictionaries. This excludes signatures, contact maps and
envelope overhead. Report omitted messages in ``x``. Apply gzip after
selection and impose a separate decompression limit.

An outgoing sync response alone does not establish delivery. A matching
``PT_WRITE_REPLY`` covering the entire reverse write confirms transport
receipt by one peer. It does not establish signature acceptance, onward
propagation or human readership. Missing acknowledgements are inconclusive.

Participant and link display
----------------------------

Group verified authors by signing public key. Nicknames can collide.
For an absent or blank nickname, render public key bytes at zero-based
offsets 8, 9 and 10 as six uppercase hexadecimal digits. For example,
``A5 6C 73`` becomes ``A56C73``. This display label can also collide.
Do not replace the signed nickname field.
The optional ``f_pk`` advertises a friend key and does not establish
friendship or liveness. A public channel link such as
``chat:?BiglyBT%3A%20Language%3A%20en`` names the UTF-8 channel
``BiglyBT: Language: en``. Decode the channel component once. Keep
anonymous and friend URI schemes separate from public channels.

Security Considerations
=======================

* ``general_secret`` provides domain separation and casual obfuscation only;
  public channels MUST NOT be assumed confidential against any party that knows
  the channel ``user_key``.
* ``SHA1withECDSA`` and ``MD5withRSA`` are specified for wire compatibility with
  existing BiglyBT nodes; implementers SHOULD isolate these legacy algorithms
  solely to ``azmsgsync`` interoperability.
* Nodes MUST enforce ``MAX_MESSAGE_SIZE`` (600 bytes),
  ``MAX_MESSSAGE_REPLY_SIZE`` (4096 bytes), and STS rate limits to prevent
  amplification and memory-exhaustion attacks.
