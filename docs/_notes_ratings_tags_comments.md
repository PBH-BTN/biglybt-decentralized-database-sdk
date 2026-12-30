# Reverse Engineering Notes: Torrent Ratings (`azrating`), Tag Exchange (`RelatedContentManager`), & Torrent Comments

## 1. Torrent Ratings (`azrating` v1.9)
- Key derivation (`KeyGenUtils.buildRatingKey`): `infohash[0..19] || ".rating"` (27 raw bytes, then SHA-1 hashed by DDB/DHT).
- Value Bencode dict (`RatingData.java`):
  - `"s"`: Integer 1..5 (`MAX_SCORE=5`, 0 = unrated / never published)
  - `"n"`: UTF-8 bytes nickname (empty `""` when comment is empty; default `"Anonymous"`)
  - `"c"`: UTF-8 bytes comment (UI soft cap ~150 chars; DDB max 509 bytes)
- DDB write flags: `FL_ANON` -> `DHT.FLAG_SINGLE_VALUE | DHT.FLAG_ANON` = `0x0010`.
- Republish: 8h original / 30m cache. Aggregation: arithmetic mean of `score > 0` values, truncated to 1 decimal place for display.
- Public vs I2P: writes to all active DDBs on download; reads prefer `AT_PUBLIC`.

## 2. Torrent Tag Exchange / Sharing (`RelatedContentManager`)
- Exclusively via BiglyBT DHT (`az:rcm:assoc:` records); NO BitTorrent peer-wire tag message exists.
- DHT Key: `("az:rcm:assoc:" + UPPER_HEX(infohash)).getBytes("UTF-8")` (53 bytes).
- DHT write flag: `DHTPlugin.FLAG_ANON` (`0x0010`); read flag: `DHTPlugin.FLAG_SINGLE_VALUE` (`0x0000`).
- Bencode dict keys:
  - `"d"`: related torrent title (UTF-8)
  - `"r"`: random int `abs(rand % 1000)`
  - `"h"`: target 20-byte infohash (mutually exclusive with `"t"`)
  - `"t"`: tracker host
  - `"p"`: creation date in hours (`creationDate / 3600`)
  - `"v"`: version (`VERSION_INITIAL` / `VERSION_BETTER_SCRAPE`)
  - `"l"`: leechers, `"z"`: seeds, `"s"`: size in bytes
  - `"k"`/`"w"`: secondary RCM lookup keys
  - `"g"`: binary-encoded tags for target (`to_download`)
  - `"m"`: binary-encoded tags for source (`from_download`, i.e., key hash)
  - `"b"`: publisher bucket `from_info.getRand() % 100`
  - `"o"`: network bitmask byte (`NET_PUBLIC`, `NET_I2P`, `NET_TOR`; omitted if `NET_PUBLIC`)
- Binary tag blob format (`"m"` and `"g"`): concatenated `<uint8 length L><L bytes UTF-8 lowercased tag>`, `MAX_TAG_LENGTH=20`, `MAX_TAGS_TOTAL_LENGTH=64`, shuffled before encoding.
- Internal synthetic tags (`"_i2p_"`, `"_tor_"`, `"_hybrid_"`, `"_v2_"`) match `startsWith("_") && endsWith("_")` and are filtered out when saving discovered swarm tags (`AT_SWARM_TAGS`, capped at 16).

## 3. Torrent Comments
Three distinct mechanisms:
1. `azrating` DDB comment (`"c"` field in `infohash || ".rating"`, requires `score >= 1`, `FLAG_ANON = 0x0010`).
2. Per-torrent `azmsgsync` chat channel (`BuddyPluginUtils.getChatKey(Torrent)`):
   - Channel key: `"Download: " + torrent_name + " {" + UPPER_HEX(infohash) + "}"` (null for private torrents).
   - Rating writes cross-post `"Rating: <score>[, <comment>]"` with `flags = {"o": 1}`.
   - Origin flags `"o"`: `0`=user, `1`=ratings, `2`=seed_req, `3`=subs, `4`=search.
3. Local-only user comment (`DownloadManagerState.AT_USER_COMMENT = "comment"`), not networked.
