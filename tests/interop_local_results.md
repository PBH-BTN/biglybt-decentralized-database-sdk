# BiglyBT 4-Language Cross-Interop Local UDP Test Results

This is the initial diagnostic run. See the [final interoperability report](interoperability_report.md) for the subsequent four-language matrix.

**Date:** 2026-12-30  
**Host:** `127.0.0.1` (loopback UDP, `NW_BIGLYBT_MAIN = 4`, AzDHT v55)  
**Test Script:** `/working_dir/c_3b74ca0de1abf4c0/tests/run_interop_local.sh`

## Binaries Tested
- **Java:** `java -jar /working_dir/c_3b74ca0de1abf4c0/sdks/java/build/biglybt-sdk.jar`
- **Go:** `/working_dir/c_3b74ca0de1abf4c0/sdks/go/bin/biglybt-sdk`
- **Rust:** `/working_dir/c_3b74ca0de1abf4c0/sdks/rust/target/release/biglybt-sdk`
- **C++:** `/working_dir/c_3b74ca0de1abf4c0/sdks/cpp/build/biglybt-sdk`

---

## 1. Mesh PING Matrix (12/12 PASS)

All 4 languages successfully exchanged PRUDP v55 `ACT_REQUEST_PING (1024)` / `ACT_REPLY_PING (1025)` packets across all 12 cross-language pairs:

| Source \ Target | Java (:26881) | Go (:26882) | Rust (:26883) | C++ (:26884) |
|---|---|---|---|---|
| **Java** | — | **PASS** | **PASS** | **PASS** |
| **Go** | **PASS** | — | **PASS** | **PASS** |
| **Rust** | **PASS** | **PASS** | — | **PASS** |
| **C++** | **PASS** | **PASS** | **PASS** | — |

---

## 2. DDB Cross-Language Put/Get

### Automated `run_interop_local.sh` (original run)
- `DDB PUT go -> java`: **FAIL** (`rc=124` timeout)
- `DDB PUT cpp -> rust`: **FAIL** (`rc=124` timeout)
- All dependent `ddb-get` calls returned 0 values (or timed out).

### Targeted Diagnostic Run (with live daemons & ample `--duration`)
| Operation | Result | Output |
|---|---|---|
| `java ddb-put -> go` | **PASS** | `DDB PUT OK (replicas=1, key=tk)` |
| `java ddb-put -> rust` | **PASS** | `DDB PUT OK (replicas=1, key=tk)` |
| `java ddb-put -> cpp` | **PASS** | `DDB PUT OK (replicas=1, key=tk)` |
| `java ddb-get <- go` | **PASS** | `from-java-to-go` |
| `go ddb-get <- go` | **PASS** | `from-java-to-go` |
| `rust ddb-get <- go` | **PASS** | `from-java-to-go` |
| `cpp ddb-get <- go` | **PASS** | `from-java-to-go` |
| `java ddb-get <- cpp` | **PASS** | `from-java-to-cpp` |
| `rust ddb-get <- rust` | **PASS** | `from-java-to-rust` |
| `java/go/cpp ddb-get <- rust` | **FAIL** | `0 value(s)` (see Root Cause #1) |
| `go ddb-put -> go` | **FAIL** | `stored_remote=0` (see Root Cause #2) |

---

## 3. Torrent Ratings (`azrating`) Cross-Language

| Operation | Result | Output |
|---|---|---|
| `java rating-put -> go` | **PASS** | `RATING PUT OK (replicas=1, score=5)` |
| `java rating-get <- go` | **PASS** | `count=1 mean=5.0 [5/5] JavaTester: Great from Java` |
| `rust rating-get <- go` | **PASS** | `count=1 mean=5.0 score=5 nick='JavaTester' comment='Great from Java'` |
| `go rating-get <- go` | **FAIL** | `count=0 mean=0.0` (see Root Cause #3) |
| `rust/go rating-put -> java` | **FAIL** | Timed out in `run_interop_local.sh` (see Root Cause #2) |

---

## 4. Torrent Tag Exchange (`az:rcm:assoc:`) Cross-Language

| Operation | Result | Output |
|---|---|---|
| `cpp tags-put -> go` | **PASS** | In `run_interop_local.sh` |
| `java tags-put -> go` | **PASS** | `TAGS PUT OK (replicas=1, tags=[linux, iso, opensource])` |
| `java tags-get <- go` | **PASS** | `[opensource, linux, iso]` |
| `go tags-get <- go` | **PASS** | `records=1 user_tags=[opensource linux iso]` |
| `rust tags-get <- go` | **PASS** | `records=1 merged=["opensource", "linux", "iso"]` |
| `cpp tags-get <- go` | **NOT RE-TESTED LIVE** | Go daemon `--duration 30` exited immediately before C++ ran |

---

## 5. Community Chat (`azmsgsync` + `prime192v2` ECDSA-SHA1 + AES-128-CBC + `ACT_DATA`)

Cross-language pull sync (`chat-send --wait 15` acting as server, other languages running `chat-sync --peer`):

| Sender \ Receiver | Java | Go | Rust | C++ |
|---|---|---|---|---|
| **Java** (`java-bot`) | — | **FAIL** (Go `ACT_DATA Call` timeout) | **PASS** (`added=1 [o=Some(0)] java-bot: Hello from Java!`) | **PASS** (`Synced 1 [java-bot] Hello from Java!`) |
| **Go** (`go-bot`) | **PASS** (`<go-bot> Hello from Go!`) | — | **PASS** (`added=1 [o=None] go-bot: Hello from Go!`) | **PASS** (`Synced 1 [go-bot] Hello from Go!`) |
| **Rust** (`rust-bot`) | **FAIL** (ping timeout) | **FAIL** (ping timeout) | — | **FAIL** (ping timeout) |
| **C++** (`cpp-bot`) | **PASS** (`<cpp-bot> Hello from C++!`) | **PASS** (`nick="cpp-bot" msg="Hello from C++!"`) | **PASS** (`added=1 [o=Some(0)] cpp-bot: Hello from C++!`) | — |

**7 of 12 cross-language `azmsgsync` pairs passed end-to-end**, proving wire-level compatibility of:
- `dht_listen_key` / `peek_xfer_key` / `general_secret` derivation across Java, Go, Rust, and C++
- AES-128-CBC / PKCS#5/#7 encryption & decryption envelope (`IV(16B) || ciphertext`)
- `prime192v2` ECDSA-SHA1 ASN.1 DER signatures and 49-byte uncompressed public keys
- `BloomFilterAddOnly` signed-int32 hashing and canonical Bencode
- `DHTUDPPacketData` (`ACT_DATA=1035`) bidirectional Request-header framing

---

## Diagnosed Root Causes

1. **Rust `FIND_VALUE` / `STORE` reply handling (`java/go/cpp ddb-get <- rust` = 0, while `rust ddb-get <- rust` = 1):**
   Rust stores values received from Java's `STORE` and returns them to Rust's own `ddb-get`, but Java/Go/C++ receive 0 values from Rust's `FIND_VALUE` reply — indicating a subtle difference in Rust's `FIND_VALUE` reply or `contacts`/key lookup handling when queried by external nodes.
2. **Go `ddb-put` / `rating-put` (`stored_remote=0` and timeouts against Java/Rust daemons):**
   When Go executes `bootstrap` + `ddb-put` against itself or another single-node daemon, `stored_remote=0` was returned in the self-test and timeouts occurred under `run_interop_local.sh`'s 10s wrapper. Meanwhile, Java `ddb-put` -> Go, Rust, and C++ all succeeded with `replicas=1`.
3. **Go `rating-get` (`count=0` even after Java `rating-put -> go` succeeded and Java/Rust both read `score=5` from Go):**
   Go's `rating-get` returned `0` entries while querying the same Go daemon from which both Java and Rust successfully read `JavaTester`'s rating.
4. **Java `MsgSyncChatClient.handleSyncRequest` is pull-only (does not serve messages pushed by short-lived `chat-send`):**
   In `run_interop_local.sh`, `go`/`rust`/`cpp` ran `chat-send --wait 1`, which posts locally and sends an `RT_SYNC_REQUEST` (pull), then exits. When `chat-sync` later queried the Java daemon, the daemon had 0 stored messages because `RT_SYNC_REQUEST` carries a Bloom filter of known IDs rather than full message bodies. Testing with `chat-send --wait 15` as the peer resolved this and yielded 7/12 cross-language passes.
5. **Go `ACT_DATA Call` timeout against Java (`go chat-sync <- java`):**
   Both Rust and C++ successfully completed `ACT_DATA` `chat-sync` against Java (`added=1`), and Go succeeded against C++. Go's timeout against Java specifically warrants checking `ACT_DATA` reply `transaction_id` / `connection_id` / `key` matching between Go's client and Java's `sendDataChunks`.
6. **Rust `chat-send` did not respond to `ACT_REQUEST_PING` while waiting (`--wait 15`):**
   Rust printed `CHAT_SEND ...` and exited/blocked without servicing incoming UDP packets during `--wait 15`, causing Java/Go/C++ `bootstrap` pings to time out.
7. **Daemon lifetime in `run_interop_local.sh`:**
   Java/Go/Rust/C++ CLI invocations across sequential suites occasionally exceeded short `--duration` windows during diagnostic runs (e.g., C++ `tags-get` and `ddb-get`). Longer `--duration` values should be used when running the full matrix sequentially.
