# Live BiglyBT Network Test Results

## Dual-stack community and ordering check (2026-12-30)

In one read-only Java desktop session on `BiglyBT: General: Help`,
`PublicSmoke` with `-Ddemo.requireBoth=true` recorded 5 successful IPv4 sync
replies and 1 IPv6 reply. The two DHT tables held 61 and 41 contacts.
Of 133 cached channel candidates, 6 distinct endpoints responded within
the sample. The test matched and reverified 89 displayed messages, counted
33 participants and checked 54 resolved predecessor links. A separate
run received messages over IPv6 while IPv4 bootstrap was unavailable.

Fresh Linux CLI builds also received and verified public messages in
independent network-4 checks (Go 28, Rust 17, C++ 28). These are sample
counts, not a throughput comparison. No public messages were posted.

Local checks covered the native 12-byte signature prefix, old 8-byte
references, a late parent with two children, repeat synchronization and
channel navigation. The four-language matrix passed all 48 checks,
including 12 directed chat pairs. See `demo-client/README.md` for the
dual-stack test and `tests/run_final_interop.sh` for the local matrix.

## Earlier public community sync follow-up (2026-12-30)

The four clients joined `BiglyBT: General: Help` using `dht.biglybt.com:6881`
on network 4 without a manually supplied peer. These were read-only sync
checks. Each count is from a single run and varies with the responding peer.

| Client | Environment | Verified messages |
| --- | --- | ---: |
| Java desktop (PublicSmoke) | Windows, JDK 21 | 22 rendered |
| Go | Linux, Alpine | 22 |
| Rust (release) | Linux, Alpine | 27 |
| C++ | Linux, Alpine | 27 |

For each freshly built Go, Rust or C++ CLI, run the following command
from its binary directory. Check the message count and decoded messages.
The CLI stops after a successful batch. Timeouts can occur before a live
peer responds.

```sh
./biglybt-sdk chat-sync --network 4 --bootstrap dht.biglybt.com:6881 --channel "BiglyBT: General: Help" --wait 3
```

The public seed replied to FIND_NODE even when PING timed out. Discovery
used SHA1(dht_listen_key) on the wire. Sync responses arrived in reverse
writes after transfer acknowledgements. These checks did not publish
chat messages or test public ratings, tags or Peek.

## Earlier sandbox run

- **Date**: 2026-12-30T02:44+09:00
- **Environment**: Linux x86_64 sandbox
- **Target bootstrap**: `dht.biglybt.com:6881` (`NW_BIGLYBT_MAIN=4` and `NW_MAIN=0`)

## SDK Binaries Verified Present

| SDK | Path | Size (bytes) |
|---|---|---:|
| Java | `/working_dir/c_3b74ca0de1abf4c0/sdks/java/build/biglybt-sdk.jar` | 86,738 |
| Go | `/working_dir/c_3b74ca0de1abf4c0/sdks/go/bin/biglybt-sdk` | 4,549,375 |
| Rust | `/working_dir/c_3b74ca0de1abf4c0/sdks/rust/target/release/biglybt-sdk` | 12,484,384 |
| C++ | `/working_dir/c_3b74ca0de1abf4c0/sdks/cpp/build/biglybt-sdk` | 384,568 |

*(Note: A copy of the Go SDK built in this session is also at `/working_dir/c_1392b112ab010885/sdks/go/bin/biglybt-sdk`, 4,549,375 bytes.)*

## 1. Network / UDP Reachability Probe

### DNS Resolution (via system resolver)
- `dht.biglybt.com` → `34.203.76.220:6881` (`AF_INET`, UDP)
- `dht6.biglybt.com` → `2600:1f18:2b8:c402:defd:58c2:76c7:3686:6881` (`AF_INET6`, UDP)

### Raw Outbound UDP Probe (Python DNS Query)
| Target | Result | Elapsed |
|---|---|---:|
| `8.8.8.8:53` (UDP) | `FAILED: timed out` | 3003.4 ms |
| `1.1.1.1:53` (UDP) | `FAILED: timed out` | 3003.4 ms |

**Diagnosis**: System DNS resolution succeeds (via host/proxy resolver), but raw outbound UDP packets/replies to public internet hosts (`8.8.8.8:53`, `1.1.1.1:53`) time out unconditionally. The timeouts against `dht.biglybt.com:6881` (`34.203.76.220:6881`) are therefore caused by **sandbox firewall blocking of outbound UDP traffic/replies**, not a wire-format defect in the SDKs.

### AzDHT `ping` Results Across All 4 SDKs

| SDK | Network | Exit Code | Elapsed | Output (verbatim) |
|---|---:|---:|---:|---|
| Java | `4` | `1` | 5200 ms | `java.io.IOException: AzDHT RPC timeout after 5000ms to dht.biglybt.com/34.203.76.220:6881` |
| Java | `0` | `1` | 5120 ms | `java.io.IOException: AzDHT RPC timeout after 5000ms to dht.biglybt.com/34.203.76.220:6881` |
| Go | `4` | `1` | 5138 ms | `ERROR: azdht: RPC 1024 to 34.203.76.220:6881 timed out after 5s` |
| Go | `0` | `1` | 5007 ms | `ERROR: azdht: RPC 1024 to 34.203.76.220:6881 timed out after 5s` |
| Rust | `4` | `1` | 5005 ms | `ERROR: RPC timeout waiting for 34.203.76.220:6881` |
| Rust | `0` | `1` | 5006 ms | `ERROR: RPC timeout waiting for 34.203.76.220:6881` |
| C++ | `4` | `1` | 6011 ms | `Node started on port 35996 (network=4)` / `Warning: bootstrap 34.203.76.220:6881 did not respond` / `TIMEOUT from 34.203.76.220:6881` |
| C++ | `0` | `1` | 6012 ms | `Node started on port 50024 (network=0)` / `Warning: bootstrap 34.203.76.220:6881 did not respond` / `TIMEOUT from 34.203.76.220:6881` |

## 2. Live BiglyBT Community Chat Sync (`azmsgsync`)
- **Skipped** — blocked by sandbox firewall dropping outbound UDP packets/replies (confirmed by raw UDP DNS probe above).

## 3. Live BiglyBT DDB / Ratings / Tags Lookup
- **Skipped** — blocked by sandbox firewall dropping outbound UDP packets/replies (confirmed by raw UDP DNS probe above).

## Original sandbox conclusion
- All 4 standalone SDK binaries exist and executed cleanly with accurate timeout handling against resolved IP `34.203.76.220:6881` on both `NW_BIGLYBT_MAIN=4` and `NW_MAIN=0`.
- This run did not establish public connectivity. See the later community sync results above.
