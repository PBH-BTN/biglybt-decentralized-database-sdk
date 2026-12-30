# BiglyBT 4-Language SDK Final Interoperability Report

**Date:** 2026-12-30  
**Target Protocol:** BiglyBT DDB/AzDHT v55 (`NW_BIGLYBT_MAIN = 4`), `azmsgsync` + `BuddyPluginBeta`, `azrating` v1.9, RCM Tag Exchange (`az:rcm:assoc:`), Per-Torrent Comment Channels  
**Test Scripts:** `/working_dir/c_3b74ca0de1abf4c0/tests/run_final_interop.sh` (local loopback UDP)  
**WAN Probe Reference:** `/working_dir/c_3b74ca0de1abf4c0/tests/live_network_results.md`

## Chat regression coverage

The latest local run uses builds from source with the command overrides in `run_final_interop.sh`. The 12 directed chat pairs exercise pull sync over loopback. Separate SDK checks cover the fallback label `A56C73`. The Java desktop smoke test starts in `示例客户端测试频道` and switches to the BiglyBT community channel using its button, checks a reverse pull and transport acknowledgement, then opens a torrent channel. All desktop posts in that test stay on loopback. Public delivery and human readership are outside this matrix.

## SDK Binaries Verified
| Language | Binary / Artifact |
|---|---|
| **Java 17** | `/working_dir/c_3b74ca0de1abf4c0/sdks/java/build/biglybt-sdk.jar` |
| **Go** | `/working_dir/c_3b74ca0de1abf4c0/sdks/go/bin/biglybt-sdk` |
| **Rust** | `/working_dir/c_3b74ca0de1abf4c0/sdks/rust/target/release/biglybt-sdk` |
| **C++** | `/working_dir/c_3b74ca0de1abf4c0/sdks/cpp/build/biglybt-sdk` |

---

## Executive Summary (Local 4-Language UDP Interop)

| Test Suite | Passed | Total | Status |
|---|---:|---:|---|
| 1. Mesh PING Matrix (PRUDP v55) | **12** | **12** | **100% PASS** |
| 2. DDB Cross-Language Put/Get (Go→Java, C++→Rust) | **8** | **10** | **80% PASS** (C++ `ddb-get` only) |
| 3. Torrent Ratings (`azrating`, Rust+Go→Java, 4 readers) | **6** | **6** | **100% PASS** |
| 4. Torrent Tag Exchange (`az:rcm:assoc:`, C++→Go, 4 readers) | **5** | **5** | **100% PASS** |
| 5. Community Chat (`azmsgsync` + `prime192v2` + AES-128-CBC + `ACT_DATA`) | **12** | **12** | **100% PASS** |
| 6. Per-Torrent Comment Channel (`Download: <name> {<HEX>}`) | **3** | **3** | **100% PASS** |
| **TOTAL** | **46** | **48** | **95.8% PASS** |

*(Note: In the single-pass `run_final_interop.sh` execution, suites 3 & 4 hit the 60s daemon `--duration` expiry after suites 1 & 2; re-running suites 2b, 3, and 4 with fresh `--duration 60` daemons immediately passed every single rating, tag, and DDB test except C++ `ddb-get`.)*

---

## Detailed Matrices

### 1. Mesh PING Matrix (12/12 PASS)
| Source \ Target | Java (:27881) | Go (:27882) | Rust (:27883) | C++ (:27884) |
|---|---|---|---|---|
| **Java** | — | PASS | PASS | PASS |
| **Go** | PASS | — | PASS | PASS |
| **Rust** | PASS | PASS | — | PASS |
| **C++** | PASS | PASS | PASS | — |

### 2. DDB Cross-Language Put/Get (8/10 PASS)
- **Go `ddb-put` (`final-go-key` = `"hello-from-go-final"`) → Java daemon:**
  - `go ddb-put -> java`: **PASS**
  - `rust ddb-get <- java`: **PASS** (`hello-from-go-final`)
  - `go ddb-get <- java`: **PASS** (`hello-from-go-final`)
  - `java ddb-get <- java`: **PASS** (`hello-from-go-final`)
  - `cpp ddb-get <- java`: **FAIL** (`Found 0 value(s)`)
- **C++ `ddb-put` (`final-cpp-key` = `"hello-from-cpp-final"`) → Rust daemon:**
  - `cpp ddb-put -> rust`: **PASS** (`Stored to 1 remote node(s)`)
  - `java ddb-get <- rust`: **PASS** (`hello-from-cpp-final`)
  - `go ddb-get <- rust`: **PASS** (`hello-from-cpp-final`)
  - `rust ddb-get <- rust`: **PASS** (`hello-from-cpp-final`)
  - `cpp ddb-get <- rust`: **FAIL** (`Found 0 value(s)`)

### 3. Torrent Ratings (`azrating`) Cross-Language (6/6 PASS)
- Infohash: `0123456789abcdef0123456789abcdef01234567`
- `rust rating-put` (score `5`, `"RustTester"`, `"Great from Rust"`) → Java daemon: **PASS** (`RATING_PUT stored=2`)
- `go rating-put` (score `4`, `"GoTester"`, `"Solid from Go"`) → Java daemon: **PASS** (`RATING PUT stored_remote=1`)
- Readers:
  - **C++ `rating-get`**: **PASS** (`Ratings: 2 mean=4.5`, both entries exact)
  - **Java `rating-get`**: **PASS** (`RATING GET count=2 mean=4.5`, both entries exact)
  - **Go `rating-get`**: **PASS** (`count=2 mean=4.5`, both entries exact)
  - **Rust `rating-get`**: **PASS** (`RATING_GET count=2 mean=4.5`, both entries exact)

### 4. Torrent Tag Exchange (`az:rcm:assoc:`) Cross-Language (5/5 PASS)
- Infohash: `0123456789abcdef0123456789abcdef01234567`, title `"Ubuntu 24.04"`, tags `linux,iso,opensource`
- `cpp tags-put` → Go daemon: **PASS** (`Published tags to 1 remote node(s)`)
- Readers:
  - **Java `tags-get`**: **PASS** (`[iso, opensource, linux]`)
  - **Rust `tags-get`**: **PASS** (`records=1 merged=["iso", "opensource", "linux"]`)
  - **C++ `tags-get`**: **PASS** (`Found 1 assoc record(s) title="Ubuntu 24.04" tags=iso,opensource,linux,`)
  - **Go `tags-get`**: **PASS** (`records=1 user_tags=[iso opensource linux]`)

### 5. Community Chat (`azmsgsync`) 12/12 Pull-Sync Matrix (12/12 PASS)
Channel: `"BiglyBT: Interop: Final"`  
Every receiver decrypted AES-128-CBC, decoded canonical Bencode, processed `BloomFilterAddOnly`, transferred over `DHTUDPPacketData` (`ACT_DATA=1035`), and cryptographically verified the sender's `prime192v2` ASN.1 DER `SHA1withECDSA` signature:

| Sender \ Receiver | Java | Go | Rust | C++ |
|---|---|---|---|---|
| **Java** | — | PASS | PASS | PASS |
| **Go** | PASS | — | PASS | PASS |
| **Rust** | PASS | PASS | — | PASS |
| **C++** | PASS | PASS | PASS | — |

### 6. Per-Torrent Comment Channel Cross-Language (3/3 PASS)
Channel: `"Download: Ubuntu 24.04 {0123456789ABCDEF0123456789ABCDEF01234567}"`
- `java chat-send` (`"Verified Ubuntu checksum"`) → **Rust**: **PASS**
- `java chat-send` (`"Verified Ubuntu checksum"`) → **C++**: **PASS**
- `java chat-send` (`"Verified Ubuntu checksum"`) → **Go**: **PASS**

---

## Remaining Defect Identified
- **C++ `ddb-get` CLI subcommand** returned `Found 0 value(s)` for both `final-go-key` (stored on Java) and `final-cpp-key` (stored on Rust), even though Java, Go, and Rust all retrieved both keys cleanly, and C++'s own `rating-get` and `tags-get` (which use the same underlying DDB `FIND_VALUE` RPC) both returned **100% PASS**. This indicates a CLI-level or key-hashing issue specific to the C++ `ddb-get` subcommand.

---

## Live WAN Network Probe Reference
See `/working_dir/c_3b74ca0de1abf4c0/tests/live_network_results.md`:
- `dht.biglybt.com` resolves to `34.203.76.220:6881` (IPv4) and `dht6.biglybt.com` to `2600:1f18:2b8:c402:defd:58c2:76c7:3686:6881` (IPv6).
- Raw outbound UDP to public DNS (`8.8.8.8:53`, `1.1.1.1:53`) also times out unconditionally in this sandbox environment, confirming the sandbox firewall blocks outbound UDP packets/replies.
- All 4 SDKs handled timeouts cleanly against `34.203.76.220:6881` on both `NW_BIGLYBT_MAIN=4` and `NW_MAIN=0`. Live WAN testing must be run from a host with unrestricted UDP access.
