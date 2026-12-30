# BiglyBT Decentralized Distributed Database (DDB / AzDHT) — Wire-Level Reverse Engineering Notes

All constants, byte layouts, algorithms, and behavioral caveats below are extracted directly from the pre-cloned repositories at `/working_dir/c_3b74ca0de1abf4c0/repos/`.

Endianness: **Big-endian (network byte order)** for all multi-byte integers and IEEE-754 floats (`java.io.DataOutputStream` / `java.io.DataInputStream`).

---

## 1. Bootstrap, Networks, Protocol Versions & Vendor IDs

### 1.1 Bootstrap Hostnames & Default Port
Sources:
- `BiglyBT/core/src/com/biglybt/core/util/Constants.java` (lines 57–59)
- `BiglyBT/core/src/com/biglybt/plugin/dht/impl/DHTPluginImpl.java` (lines 69–71)

| Constant | Value |
|---|---|
| `Constants.DHT_SEED_ADDRESS_V4` | `"dht.biglybt.com"` |
| `Constants.DHT_SEED_ADDRESS_V6` | `"dht6.biglybt.com"` |
| `Constants.DHT_SEED_ADDRESS_V6_TUNNEL` | `"dht6tunnel.biglybt.com"` |
| `DHTPluginImpl.SEED_PORT` | `6881` (UDP) |

### 1.2 Network IDs (`int32`, big-endian)
Source: `BiglyBT/core/src/com/biglybt/core/dht/DHT.java` (lines 88–96)

| Constant | Value | Notes |
|---|---|---|
| `DHT.NW_MAIN` | `0` | Deprecated alias for `NW_AZ_MAIN` |
| `DHT.NW_AZ_MAIN` | `0` | Azureus/Vuze legacy IPv4 mainnet |
| `DHT.NW_AZ_CVS` | `1` | Azureus/Vuze CVS/beta IPv4 network |
| *(unused)* | `2` | Gap in numbering |
| `DHT.NW_AZ_MAIN_V6` | `3` | Azureus/Vuze IPv6 mainnet |
| `DHT.NW_BIGLYBT_MAIN` | `4` | BiglyBT mainnet (enables `PROTOCOL_VERSION_BBT_UPLOAD_STATS` = 55) |

### 1.3 Alternative Network Type IDs (`DHTTransportAlternativeNetwork`)
Source: `BiglyBT/core/src/com/biglybt/core/dht/transport/DHTTransportAlternativeNetwork.java` (lines 29–37)

| Constant | Value |
|---|---|
| `AT_MLDHT_IPV4` | `1` |
| `AT_MLDHT_IPV6` | `2` |
| `AT_I2P` | `3` |
| `AT_BIGLYBT_IPV4` | `4` |
| `AT_BIGLYBT_IPV6` | `5` |
| `AT_TOR` | `6` |

Groups: `AT_ALL_PUB = { 1, 2, 3, 6 }`, `AT_ALL_I2P = { 4, 5 }`.

### 1.4 Protocol Version Constants (`byte` / uint8)
Source: `BiglyBT/core/src/com/biglybt/core/dht/transport/udp/DHTTransportUDP.java` (lines 41–136)

| Constant | Value | Wire Feature Introduced |
|---|---|---|
| `PROTOCOL_VERSION_DIV_AND_CONT` | `6` | `has_continuation`, `diversification_type` in FIND_VALUE reply, `diversify[]` in STORE reply |
| `PROTOCOL_VERSION_ANTI_SPOOF` | `7` | `random_id` (`int32`) in FIND_NODE reply & STORE request |
| `PROTOCOL_VERSION_ENCRYPT_TT` / `PROTOCOL_VERSION_ANTI_SPOOF2` | `8` | Version 2304 |
| `PROTOCOL_VERSION_FIX_ORIGINATOR` / `PROTOCOL_VERSION_NETWORKS` | `9` | `network` (`int32`) and `originator_version` (`byte`) in request/reply headers |
| `PROTOCOL_VERSION_VIVALDI` | `10` | Vivaldi coords in FIND_NODE reply & PING reply |
| `PROTOCOL_VERSION_REMOVE_DIST_ADD_VER` | `11` | `value.version` (`int32`) replaces distance in `DHTTransportValue` |
| `PROTOCOL_VERSION_XFER_STATUS` | `12` | `node_status` (`int32`) in FIND_NODE reply (2306) |
| `PROTOCOL_VERSION_SIZE_ESTIMATE` | `13` | `estimated_dht_size` (`int32`) in FIND_NODE reply (2400) |
| `PROTOCOL_VERSION_VENDOR_ID` / `PROTOCOL_VERSION_BLOCK_KEYS` | `14` | `vendor_id` (`byte`) in headers; `db_keys_blocked` & `total_key_blocks_received` in STATS (2402) |
| `PROTOCOL_VERSION_GENERIC_NETPOS` | `15` | Tagged list format for Vivaldi; `stats_type` (`int32`) in STATS request/reply (2500) |
| `PROTOCOL_VERSION_VIVALDI_FINDVALUE` | `16` | Vivaldi coords in FIND_VALUE reply (when returning contacts) (2502) |
| `PROTOCOL_VERSION_ANON_VALUES` | `17` | 3111 |
| `PROTOCOL_VERSION_MORE_STATS` | `20` | Extra 5 `int64` fields in STATS reply |
| `PROTOCOL_VERSION_MORE_NODE_STATUS` | `22` | `node_status` & `estimated_dht_size` in FIND_NODE request (4204) |
| `PROTOCOL_VERSION_LONGER_LIFE` | `23` | `life_hours` (`byte`) in `DHTTransportValue` (4208) |
| `PROTOCOL_VERSION_REPLICATION_CONTROL` | `24` | `replication_control` (`byte`) in `DHTTransportValue`; max key len 255 in `DHTUDPPacketData` |
| `PROTOCOL_VERSION_REPLICATION_CONTROL2` | `25` | |
| `PROTOCOL_VERSION_REPLICATION_CONTROL3` | `26` | 4310 |
| `PROTOCOL_VERSION_RESTRICT_ID_PORTS` | `32` | Node ID hash uses `port % 1999` |
| `PROTOCOL_VERSION_RESTRICT_ID_PORTS2` | `33` | Node ID hash uses `port % 8` |
| `PROTOCOL_VERSION_RESTRICT_ID3` | `50` | IPv4 Sybil-resistant modulo node ID scheme (4407–4720) |
| `PROTOCOL_VERSION_VIVALDI_OPTIONAL` / `PROTOCOL_VERSION_PACKET_FLAGS` | `51` | `flags` (`byte`) in request/reply headers; Vivaldi V1 fallback no longer forced (4800) |
| `PROTOCOL_VERSION_ALT_CONTACTS` | `52` | Alt contact request in PING request & alt contacts in PING reply (5400/5500) |
| `PROTOCOL_VERSION_PACKET_FLAGS2` | `53` | `flags2` (`byte`) in request/reply headers |
| `PROTOCOL_VERSION_PROC_TIME` | `54` | `processing_time` (`short`) in reply header (5713) |
| `PROTOCOL_VERSION_BBT_UPLOAD_STATS` | `55` | BiglyBT 1601_B16+: optional upload/download country stats trailer on `NW_BIGLYBT_MAIN` PING/FIND_NODE/STORE |

Active versions (unless overridden by `DHT.protocol.version.min`):
- `PROTOCOL_VERSION_AZ_MAIN = 54`
- `PROTOCOL_VERSION_AZ_CVS = 54`
- `PROTOCOL_VERSION_BIGLYBT = 55`
- `PROTOCOL_VERSION_MIN_AZ = 51`
- `PROTOCOL_VERSION_MIN_AZ_CVS = 51`
- `PROTOCOL_VERSION_MIN_BIGLYBT = 51`

Per-network minimum check in `PRUDPPacket.getMinimumProtocolVersion(int network)` (`PRUDPPacket.java:149–164`): returns `51` for all networks by default.

### 1.5 Vendor IDs (`byte`)
Source: `DHTTransportUDP.java` (lines 139–143)
- `VENDOR_ID_AELITIS = 0x00` (default `VENDOR_ID_ME`)
- `VENDOR_ID_ShareNET = 0x01`
- `VENDOR_ID_NONE = (byte)0xff`

---

## 2. PRUDP / DHT UDP Transport Framing

### 2.1 Global Limits & Action IDs
Sources:
- `BiglyBT/core/src/com/biglybt/net/udp/uc/PRUDPPacket.java` (`MAX_PACKET_SIZE = 8192`, `DEFAULT_UDP_TIMEOUT = 30000` ms)
- `BiglyBT/core/src/com/biglybt/core/dht/transport/udp/impl/DHTUDPPacketHelper.java` (lines 40–60)

`DHTUDPPacketHelper.PACKET_MAX_BYTES = 1400`.

Action IDs (`int32`, big-endian; offset at 1024 to share UDP port with BitTorrent UDP tracker):

| Action Constant | Value | Direction | Class |
|---|---|---|---|
| `ACT_REQUEST_PING` | `1024` | Request | `DHTUDPPacketRequestPing` |
| `ACT_REPLY_PING` | `1025` | Reply | `DHTUDPPacketReplyPing` |
| `ACT_REQUEST_STORE` | `1026` | Request | `DHTUDPPacketRequestStore` |
| `ACT_REPLY_STORE` | `1027` | Reply | `DHTUDPPacketReplyStore` |
| `ACT_REQUEST_FIND_NODE` | `1028` | Request | `DHTUDPPacketRequestFindNode` |
| `ACT_REPLY_FIND_NODE` | `1029` | Reply | `DHTUDPPacketReplyFindNode` |
| `ACT_REQUEST_FIND_VALUE` | `1030` | Request | `DHTUDPPacketRequestFindValue` |
| `ACT_REPLY_FIND_VALUE` | `1031` | Reply | `DHTUDPPacketReplyFindValue` |
| `ACT_REPLY_ERROR` | `1032` | Reply | `DHTUDPPacketReplyError` |
| `ACT_REPLY_STATS` | `1033` | Reply | `DHTUDPPacketReplyStats` |
| `ACT_REQUEST_STATS` | `1034` | Request | `DHTUDPPacketRequestStats` |
| `ACT_DATA` | `1035` | Request (both dirs) | `DHTUDPPacketData` |
| `ACT_REQUEST_KEY_BLOCK` | `1036` | Request | `DHTUDPPacketRequestKeyBlock` |
| `ACT_REPLY_KEY_BLOCK` | `1037` | Reply | `DHTUDPPacketReplyKeyBlock` |
| `ACT_REQUEST_QUERY_STORE` | `1038` | Request | `DHTUDPPacketRequestQueryStorage` |
| `ACT_REPLY_QUERY_STORE` | `1039` | Reply | `DHTUDPPacketReplyQueryStorage` |

Note: `ACT_REPLY_STATS` (1033) is LOWER than `ACT_REQUEST_STATS` (1034) — opposite of all other request/reply pairs!

### 2.2 `connection_id` Generation
Source: `BiglyBT/core/src/com/biglybt/core/dht/transport/udp/impl/DHTTransportUDPImpl.java` (lines 3822–3835)
```java
return (0x8000000000000000L | random.nextLong());
```
MSB (`0x8000000000000000L`) is always set to distinguish DHT packets from UDP tracker packets sharing the same port. Replies echo the request's `connection_id`.

### 2.3 Request Header Layout (`PRUDPPacketRequest` + `DHTUDPPacketRequest`)
Sources: `PRUDPPacketRequest.java:123–157`, `DHTUDPPacketRequest.java:105–238`

| Offset (v≥53, IPv4) | Size | Type | Field | Condition |
|---|---|---|---|---|
| 0 | 8 | `int64` | `connection_id` | Always (MSB = 1) |
| 8 | 4 | `int32` | `action` | Always (1024..1038) |
| 12 | 4 | `int32` | `transaction_id` | Always (`next_id += rand(1..999)`) |
| 16 | 1 | `uint8` | `protocol_version` | Always (min of remote & local) |
| 17 | 1 | `uint8` | `vendor_id` | `protocol_version >= 14` (writes `0x00`) |
| 18 | 4 | `int32` | `network` | `protocol_version >= 9` |
| 22 | 1 | `uint8` | `originator_version` | `protocol_version >= 9` (sender's actual version) |
| 23 | 7 (IPv4) / 19 (IPv6) | `Address` | `originator_address` | Always (`len[1] + ip[4|16] + port[2]`) |
| 30 / 42 | 4 | `int32` | `originator_instance_id` | Always |
| 34 / 46 | 8 | `int64` | `originator_time` | Always (epoch ms) |
| 42 / 54 | 1 | `uint8` | `flags` | `protocol_version >= 51` (`GF_NONE=0x00`, `GF_DHT_SLEEPING=0x01`) |
| 43 / 55 | 1 | `uint8` | `flags2` | `protocol_version >= 53` (`VersionCheckClient.getSingleton().getDHTFlags()`) |

**Actual header size (IPv4, v≥53)**: **44 bytes** (IPv6: **56 bytes**).
*(Note: BiglyBT's own `DHTUDPPacketRequest.DHT_HEADER_SIZE` constant is `16+1+1+4+4+8+7+1+1 = 43` because it omits the 1-byte `vendor_id`.)*

### 2.4 Reply Header Layout (`PRUDPPacketReply` + `DHTUDPPacketReply`)
Sources: `PRUDPPacketReply.java:90–123`, `DHTUDPPacketReply.java:111–300`

Notice that in replies, `action` and `transaction_id` come **BEFORE** `connection_id`!

| Offset (v≥54) | Size | Type | Field | Condition |
|---|---|---|---|---|
| 0 | 4 | `int32` | `action` | Always |
| 4 | 4 | `int32` | `transaction_id` | Always |
| 8 | 8 | `int64` | `connection_id` | Always (echoed from request) |
| 16 | 1 | `uint8` | `protocol_version` | Always |
| 17 | 1 | `uint8` | `vendor_id` | `protocol_version >= 14` |
| 18 | 4 | `int32` | `network` | `protocol_version >= 9` |
| 22 | 4 | `int32` | `target_instance_id` | Always |
| 26 | 1 | `uint8` | `flags` | `protocol_version >= 51` |
| 27 | 1 | `uint8` | `flags2` | `protocol_version >= 53` |
| 28 | 2 | `uint16` | `processing_time` | `protocol_version >= 54` (ms; `0` if unknown, clamped to min `1` if `<=0`) |

**Actual header size (v≥54)**: **30 bytes**.
*(Note: BiglyBT's own `DHTUDPPacketReply.DHT_HEADER_SIZE` constant is `8+8+1+1+4+1+1+2 = 26` because it omits `vendor_id` (1 byte) and counts `network` as 1 byte instead of 4 bytes.)*

### 2.5 Header Generic Flags (`DHTTransport.java:35–36`)
- `GF_NONE = 0x00`
- `GF_DHT_SLEEPING = 0x01`
- `flags2`: sourced from `VersionCheckClient.getSingleton().getDHTFlags()`.

---

## 3. Common Primitives & Packet Payload Wire Formats

### 3.1 Common Primitives (`DHTUDPUtils.java`)

- **`serialiseLength(os, len, max_length)`** (lines 173–197):
  - `max_length < 256` -> `uint8` (1 byte)
  - `max_length < 65536` -> `uint16` (2 bytes, big-endian)
  - otherwise -> `int32` (4 bytes, big-endian)
- **`serialiseByteArray(os, data, max_length)`** (lines 246–269): `serialiseLength(len, max_length)` + `data[0..len]`.
- **`serialiseByteArrayArray(os, data, max_length)`** (lines 272–285): `serialiseLength(data.length, max_length)` + for each item `serialiseByteArray(item, max_length)`.
- **`serialiseAddress(os, addr)`** (lines 310–333): `serialiseByteArray(ip_bytes, 16)` (1-byte length `4` or `16` + raw IP bytes) + `uint16 port`. Total: **7 bytes (IPv4)** or **19 bytes (IPv6)**. If `addr.getAddress() == null`, writes `[4, 0, 0, 0, 0, 0, 0]`.
- **`serialiseContact(os, contact)`** (lines 390–408):
  - `uint8 contact_type` (`CT_UDP = 1`)
  - `uint8 protocol_version`
  - `Address external_address` (7 or 19 bytes)
  - Total: **9 bytes (IPv4)** or **21 bytes (IPv6)**.
- **`serialiseContacts(os, contacts)`** (lines 706–728): `uint16 count` (`max=65535`) + `count * Contact`.
- **`serialiseAltContact(os, c)`** (lines 435–450):
  - `uint8 network_type`, `uint8 version`, `int16 age`, `serialiseByteArray(bencoded_props, 65535)`.
- **`serialiseAltContacts(os, contacts)`** (lines 766–793): `uint8 count` (`max=64`) + `count * AltContact`.
- **`serialiseTransportValue(packet, os, value, skew)`** (lines 662–703):
  - `int32 version` (if `proto >= 11`, else `0`)
  - `int64 creation_time + skew` (epoch ms; on incoming STORE adjusted by `+skew`; on outgoing FIND_VALUE reply adjusted by `-skew`)
  - `serialiseByteArray(value_bytes, 512)` (`uint16 len` + bytes; `DHT.MAX_VALUE_SIZE = 512`)
  - `Contact originator` (9 or 21 bytes)
  - `uint8 flags` (low byte only of `DHT.FLAG_*`!)
  - `uint8 life_hours` (if `proto >= 23`)
  - `uint8 replication_control` (if `proto >= 24`; `0xFF` = default; else high nibble = republish hours 1..14, low nibble = target replicas 0..15)
- **`serialiseTransportValues(packet, os, values, skew)`** (lines 499–513): `uint16 count` (`max=65535`) + `count * TransportValue`.
- **`serialiseTransportValuesArray(packet, os, values[][], skew, max_length)`** (lines 370–385): `serialiseLength(len, max_length)` + `len * TransportValues`.
- **`serialiseVivaldi(reply, os)`** (lines 874–945; `VivaldiPositionImpl.java:231–250`):
  - If `proto >= 15`: `uint8 num_entries`, then for each: `uint8 pos_type` (`0`=NONE, `1`=VIVALDI_V1, `5`=VIVALDI_V2), `uint8 serialized_size`, `bytes[serialized_size]`.
  - Vivaldi V1 payload (16 bytes): 4 big-endian IEEE-754 `float32`: `x`, `y`, `h`, `error`.
  - If `proto < 51` and V1 absent, implementation appends a NaN V1 entry.
- **`serialiseStats(version, os, stats)`** (lines 1012–1061):
  - 17 `int64`: `db_values_stored`, `router_nodes`, `router_leaves`, `router_contacts`, `total_bytes_recv`, `total_bytes_sent`, `total_packets_recv`, `total_packets_sent`, `total_pings_recv`, `total_find_nodes_recv`, `total_find_values_recv`, `total_stores_recv`, `avg_bytes_recv`, `avg_bytes_sent`, `avg_packets_recv`, `avg_packets_sent`, `incoming_requests`.
  - `serialiseByteArray(azversion_with_bracketed_ver, 64)` (1-byte length + ASCII bytes).
  - `int64 router_uptime`, `int32 router_count`.
  - If `version >= 14`: `int64 db_keys_blocked`, `int64 total_key_blocks_recv`.
  - If `version >= 20`: `int64 db_key_count`, `int64 db_value_count`, `int64 db_store_size`, `int64 db_key_div_freq_count`, `int64 db_key_div_size_count`.
- **`serialiseUploadStats(proto, action, os)`** (lines 1538–1733; only on `NW_BIGLYBT_MAIN` with `proto >= 55`):
  - Rate-limited to 1 per 333ms. When skipped, writes single byte `0xFF`.
  - When present (v2): `byte 0x02`, `float32 total_recv`, `float32 total_sent`, then twice (recv then sent): `uint8 count` (combined max `MAX_CC_STATS = 24`), followed by `count * (byte c1, byte c2, float32 avg)` where I2P=`"X0"`, Tor=`"X1"`, other>2chars=`"X2"`.

### 3.2 RPC Request & Reply Payloads

1. **PING**
   - **Request (`1024`, `DHTUDPPacketRequestPing.java`)**:
     - If `proto >= 52`: `uint8 count` (`max=16`) + `count * (uint8 alt_network, uint8 alt_count)`.
     - If `network == 4 && proto >= 55`: `upload_stats` trailer.
   - **Reply (`1025`, `DHTUDPPacketReplyPing.java`)**:
     - If `proto >= 10`: `Vivaldi`.
     - If `proto >= 52`: `AltContacts` (capped at 16 when set).
     - If `network == 4 && proto >= 55`: `upload_stats` trailer.

2. **FIND_NODE**
   - **Request (`1028`, `DHTUDPPacketRequestFindNode.java`)**:
     - `serialiseByteArray(target_id, 64)` (`uint8 len` + bytes).
     - If `proto >= 22`: `int32 node_status` (`UNKNOWN = 0xffffffff`, `ROUTABLE = 0x00000001`), `int32 estimated_dht_size`.
     - If `network == 4 && proto >= 55`: optional `upload_stats` trailer (`is.available() > 0`).
   - **Reply (`1029`, `DHTUDPPacketReplyFindNode.java`)**:
     - If `proto >= 7`: `int32 random_id` (anti-spoof token).
     - If `proto >= 12`: `int32 node_status`.
     - If `proto >= 13`: `int32 estimated_dht_size`.
     - If `proto >= 10`: `Vivaldi`.
     - `Contacts`.

3. **FIND_VALUE**
   - **Request (`1030`, `DHTUDPPacketRequestFindValue.java`)**:
     - `serialiseByteArray(key_id, 64)` (`uint8 len` + bytes).
     - `uint8 flags`.
     - `uint8 maximum_values` (0..255).
   - **Reply (`1031`, `DHTUDPPacketReplyFindValue.java`)**:
     - If `proto >= 6`: `boolean has_continuation` (1 byte).
     - `boolean is_value` (1 byte: `true` if returning values, `false` if returning contacts).
     - If `is_value`:
       - If `proto >= 6`: `byte diversification_type` (`1`=NONE, `2`=FREQ, `3`=SIZE).
       - `TransportValues` (times adjusted by `-clock_skew`).
     - Else (`!is_value`):
       - `Contacts`.
       - If `proto >= 16`: `Vivaldi`.

4. **STORE**
   - **Request (`1026`, `DHTUDPPacketRequestStore.java`)**:
     - If `proto >= 7`: `int32 random_id` (must match token from responder's FIND_NODE reply).
     - `serialiseByteArrayArray(keys, 255)` (`uint8 key_count`, then for each `uint8 len + bytes`).
     - `serialiseTransportValuesArray(value_sets, skew=0, 255)` (`uint8 set_count`, then for each `TransportValues`).
     - Constants: `MAX_KEYS_PER_PACKET = 255`, `MAX_VALUES_PER_KEY = 255`.
   - **Reply (`1027`, `DHTUDPPacketReplyStore.java`)**:
     - If `proto >= 6`: `serialiseByteArray(diversify, 255)` (`uint8 len` + 1 div-type byte per key).
     - If `network == 4 && proto >= 55`: optional `upload_stats` trailer (`is.available() > 0`).

5. **STATS**
   - **Request (`1034`, `DHTUDPPacketRequestStats.java`)**:
     - If `proto >= 15`: `int32 stats_type` (`STATS_TYPE_ORIGINAL = 1`, `STATS_TYPE_NP_VER2 = 2`).
   - **Reply (`1033`, `DHTUDPPacketReplyStats.java`)**:
     - If `proto >= 15`: `int32 stats_type`.
     - If `stats_type == 1` (or `proto < 15`): `serialiseStats(proto, os, original_stats)`.
     - Else: `serialiseByteArray(new_stats, 65535)`.

6. **KEY_BLOCK**
   - **Request (`1036`, `DHTUDPPacketRequestKeyBlock.java`)**:
     - `int32 random_id`.
     - `serialiseByteArray(key_block_request, 255)`.
     - `serialiseByteArray(key_block_signature, 65535)`.
   - **Reply (`1037`, `DHTUDPPacketReplyKeyBlock.java`)**:
     - Empty payload (reply header only).

7. **QUERY_STORE**
   - **Request (`1038`, `DHTUDPPacketRequestQueryStorage.java`)**:
     - `uint8 header_length`.
     - `int16 num_keys`.
     - For each key: `uint8 prefix_length`, `byte[prefix_length] prefix`, `int16 num_suffixes`, `num_suffixes * byte[header_length - prefix_length] suffix`.
   - **Reply (`1039`, `DHTUDPPacketReplyQueryStorage.java`)**:
     - `int16 size`.
     - If `size > 0`:
       - `uint8 header_length`.
       - **CRITICAL WIRE BUG / QUIRK** (`DHTUDPPacketReplyQueryStorage.java:75, 125`): BiglyBT allocates `byte[] bitmap = new byte[size + 7/8];`. Because `/` binds tighter than `+`, `7/8 == 0`, so **the bitmap on the wire is `size` bytes long**, NOT `(size + 7) / 8`! Only the first `ceil(size/8)` bytes contain packed MSB-first presence bits; the rest are zero-padded.
       - For each `i` in `0..size-1` where presence bit is 1: `byte[header_length]` entry.

8. **ERROR**
   - **Reply (`1032`, `DHTUDPPacketReplyError.java`)**:
     - `int32 error_type`: `ET_UNKNOWN = 0`, `ET_ORIGINATOR_ADDRESS_WRONG = 1`, `ET_KEY_BLOCKED = 2`.
     - If `1`: `Address originator_address` (7 or 19 bytes).
     - If `2`: `serialiseByteArray(key_block_request, 255)`, `serialiseByteArray(key_block_signature, 65535)`.

---

## 4. Routing, Node ID & Anti-Spoofing

### 4.1 Node ID Computation (`DHTUDPUtils.getNodeID`, lines 70–160)
20-byte SHA-1 hash of a string `key`:
- Unresolved hostname equal to `dht6.biglybt.com`: `key = "IPv6SeedHack"`.
- `proto >= 50` (`PROTOCOL_VERSION_RESTRICT_ID3`) & IPv4:
  ```java
  long K2 = 2500, K3 = 50, K4 = 5;
  long result = port % K4;
  result = ((((long)b[3] << 8) & 0x000000ff00L) | result) % K3;
  result = ((((long)b[2] << 16) & 0x0000ff0000L) | result) % K2;
  result = ((((long)b[1] << 24) & 0x00ff000000L) | result);
  result = ((((long)b[0] << 32) & 0xff00000000L) | result);
  key = String.valueOf(result);
  ```
- `proto >= 50` & IPv6, OR `proto >= 33`: `key = ia.getHostAddress() + ":" + (port % 8)`.
- `proto >= 32`: `key = ia.getHostAddress() + ":" + (port % 1999)`.
- Earlier: `key = ia.getHostAddress() + ":" + port`.
- Final: `SHA-1(key.getBytes())`.

### 4.2 Kademlia Default Parameters (`DHTControl.java:42–52`)
| Constant | Default | Meaning |
|---|---|---|
| `K_DEFAULT` | `20` | Contacts per k-bucket |
| `B_DEFAULT` | `4` | Node split factor |
| `MAX_REP_PER_NODE_DEFAULT` | `5` | Replacement cache per bucket |
| `SEARCH_CONCURRENCY_DEFAULT` | `5` | Concurrent search RPCs (alpha) |
| `LOOKUP_CONCURRENCY_DEFAULT` | `10` | Concurrent lookup RPCs |
| `CACHE_AT_CLOSEST_N_DEFAULT` | `1` | Closest N nodes for caching |
| `ORIGINAL_REPUBLISH_INTERVAL_DEFAULT` | `8*60*60*1000` (8h) | Original publisher republish |
| `ORIGINAL_REPUBLISH_OFFSET_DEFAULT` | `0` | Republish offset |
| `CACHE_REPUBLISH_INTERVAL_DEFAULT` | `30*60*1000` (30m) | Cache republish |
| `ENCODE_KEYS_DEFAULT` | `1` | SHA-1 encode keys before lookup/store |
| `ENABLE_RANDOM_DEFAULT` | `1` | Enable random bucket refresh lookups |

### 4.3 Anti-Spoofing (`spoof_id` / `random_id`)
Source: `BiglyBT/core/src/com/biglybt/core/dht/control/impl/DHTControlImpl.java` (lines 187, 267–269, 4590–4751)
- Local secret: random 16-byte `spoof_key`, digest = `MD5`.
- **Type 1 (`RANDOM_ID_TYPE1`, `int32` used on wire)**:
  - `data_in = spoof_key.clone()` XORed byte-for-byte with `contact.getAddress().getAddress()` (IP bytes only, no port).
  - `data_out = MD5(data_in)`.
  - `random_id = (data_out[0]<<24) | (data_out[1]<<16) | (data_out[2]<<8) | (data_out[3]&0xff)` (big-endian int32).
- **Type 2 (`RANDOM_ID_TYPE2`, 8-byte `SPOOF_ID2_SIZE`)**:
  - `data_in = spoof_key.clone()` XORed with `contact.getID()` (up to 16 bytes).
  - First 8 bytes of `MD5(data_in)`.
- Verification: checks `contact.getRandomID() == generateSpoofID(contact)` (Type 1) or byte equality (Type 2).

---

## 5. Storage, Diversification & DDB Abstraction

### 5.1 Storage Limits & TTLs (`DHTDBImpl.java`, `DHT.java`)
- `DHT.MAX_VALUE_SIZE = 512` bytes.
- `DHTDBImpl.MAX_VALUE_LIFETIME = 3*24*60*60*1000` (72 hours).
- `DHTDBImpl.ORIGINAL_REPUBLISH_INTERVAL_GRACE = 60*60*1000` (1 hour).
- `DHTDBImpl.MAX_TOTAL_SIZE = 4*1024*1024` (4 MiB).
- `DHTDBImpl.MIN_CACHE_EXPIRY_CHECK_INTERVAL = 60*1000` (1 min).

### 5.2 Value Flags (`DHT.java:58–73`)
| Flag | Value | Serialized on wire? |
|---|---|---|
| `FLAG_NONE` / `FLAG_SINGLE_VALUE` | `0x0000` | Yes (1 byte) |
| `FLAG_DOWNLOADING` | `0x0001` | Yes |
| `FLAG_SEEDING` | `0x0002` | Yes |
| `FLAG_MULTI_VALUE` | `0x0004` | Yes |
| `FLAG_STATS` | `0x0008` | Yes |
| `FLAG_ANON` | `0x0010` | Yes |
| `FLAG_PRECIOUS` | `0x0020` | Yes |
| `FLAG_BRIDGED` | `0x0040` | Yes |
| `FLAG_PUT_AND_FORGET` | `0x0100` | **No** (local only) |
| `FLAG_OBFUSCATE_LOOKUP` | `0x0200` | **No** (local only) |
| `FLAG_LOOKUP_FOR_STORE` | `0x0400` | **No** (local only) |
| `FLAG_HIGH_PRIORITY` | `0x0800` | **No** (local only) |

### 5.3 Diversification (`DHT.java:82–84`, `DHTPluginStorageManager.java:52–61, 1980–2104`)
- Types: `DT_NONE = 1`, `DT_FREQUENCY = 2`, `DT_SIZE = 3`.
- Thresholds:
  - `DIV_WIDTH = 10`
  - `DIV_FRAG_GET_SIZE = 2`
  - `DIV_EXPIRY_MIN = 48h`, `DIV_EXPIRY_RAND = 24h`
  - `LOCAL_DIVERSIFICATION_SIZE_LIMIT = 32768` (32 KiB)
  - `LOCAL_DIVERSIFICATION_ENTRIES_LIMIT = 2048` (`32768/16`)
  - `LOCAL_DIVERSIFICATION_READS_PER_MIN = 30` (over `3` samples)
- **Exact key derivation (`diversifyKey`)**:
  ```
  diversified_key = SHA-1(key_in || byte(offset))   // where offset in 0..9
  ```
  - For `DT_FREQUENCY`: PUT stores at all `DIV_WIDTH` (10) offsets; GET picks 1 random offset.
  - For `DT_SIZE`: PUT stores at `fixed_put_offsets` (2 distinct random offsets persisted per key); GET picks 2 random offsets (or all 10 if `exhaustive`).

### 5.4 DDB Key Derivation (`DDBaseHelpers.java`, `DHTControlImpl.java:4165–4193`)
- Application key encoding (`DDBaseHelpers.encode`):
  - `byte[]` -> raw bytes
  - `String` -> UTF-8 bytes
  - primitives (`Byte`, `Short`, `Integer`, `Long`, `Float`, `Double`, `Boolean`) -> rejected (`"not supported yet!"`)
  - other objects -> Java `ObjectOutputStream` serialization
- DHT key encoding (`DHTControlImpl.encodeKey`): when `encode_keys` is true (default `1`), returns `SHA-1(key_bytes)` (20 bytes).
- Transfer type key (`DDBaseHelpers.getKey`): `SHA-1(legacy_class_name.getBytes())` (using `xfer_migration` map for BiglyBT->Azureus class name compatibility, e.g., `com.biglybt.pifimpl.local.ddb.DDBaseTTTorrent` -> `org.gudy.azureus2.pluginsimpl.local.ddb.DDBaseTTTorrent`).

---

## 6. `DHTUDPPacketData` Transfer Layer (`ACT_DATA = 1035`)

Source: `BiglyBT/core/src/com/biglybt/core/dht/transport/udp/impl/DHTUDPPacketData.java`
Note: extends `DHTUDPPacketRequest` (always uses Request header framing in **both** directions!).

| Field | Size | Type | Notes |
|---|---|---|---|
| *(Request Header)* | 44 (IPv4) / 56 (IPv6) | Header | `action = 1035` |
| `packet_type` | 1 | `uint8` | `PT_READ_REQUEST = 0x00`, `PT_READ_REPLY = 0x01`, `PT_WRITE_REQUEST = 0x02`, `PT_WRITE_REPLY = 0x03` |
| `transfer_key` | 1 + len | `ByteArray(max=64)` | Identifies registered transfer handler (typically 20-byte SHA-1) |
| `key` | 1 + len | `ByteArray(max=255 if proto>=24 else 64)` | Sub-key / request key |
| `start_position` | 4 | `int32` | Byte offset in full payload |
| `length` | 4 | `int32` | Chunk byte length |
| `total_length` | 4 | `int32` | Total payload byte length |
| `data` | 2 + len | `ByteArray(max=65535)` | On `serialise`: if `data.length > 0`, slices `data[start_position : start_position + length]` |

`DHTUDPPacketData.MAX_DATA_SIZE = 1400 - 26 - 1 - 21 - 21 - 14 = 1317` bytes (using `DHTUDPPacketReply.DHT_HEADER_SIZE` constant).
`DHTTransferHandler.MAX_TRANSFER_QUEUE_BYTES = 8 * 1024 * 1024` (8 MiB).

### 6.1 Upper-Layer Usage (`azmsgsync`)
- `BiglyBT-plugin-azmsgsync/com/vuze/plugins/azmsgsync/MsgSyncPlugin.java` obtains `DHTPlugin` via `((DDBaseImpl)plugin_interface.getDistributedDatabase()).getDHTPlugin()` (or I2P via `getUtilities().getDistributedDatabases(new String[]{ AT_I2P })`).

---

## 7. Sibling Plugins Relationship to AzDHT/DDB
- **`BiglyBT-plugin-mlDHT`**: Implements standard BitTorrent Mainline DHT (BEP-5, separate UDP bencoded protocol), NOT AzDHT/DDB. Integrates with AzDHT solely as an `AlternativeContactHandler` registering `AT_MLDHT_IPV4` (1) and `AT_MLDHT_IPV6` (2) via `DHTTransportAlternativeNetwork`.
- **`BiglyBT-plugin-azutp`**: uTP transport plugin; separate from AzDHT/DDB wire protocol.
- **`BiglyBT-plugin-aznettorbrowser`**: Tor browser/network helper plugin; separate from AzDHT/DDB wire protocol.

---

## 8. Verified Gaps / Caveats
- Exact values returned at runtime by `VersionCheckClient.getSingleton().getDHTFlags()` for header `flags2` were not traced into `VersionCheckClient.java`.
- `DHTUDPPacketReplyQueryStorage.java` contains the `new byte[size + 7/8]` precedence bug on both read and write — standalone SDKs **must** preserve this exact bug (`size` bytes) to interoperate with BiglyBT.
- `DHTUDPPacketRequest.DHT_HEADER_SIZE` (43) and `DHTUDPPacketReply.DHT_HEADER_SIZE` (26) constants in BiglyBT source undercount the actual serialized header sizes (44 IPv4 / 56 IPv6 for request, 30 for reply).
