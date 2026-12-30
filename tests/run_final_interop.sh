#!/usr/bin/env bash
set -u

cd "$(dirname "$0")/.." || exit 1
JAVA_CMD="${JAVA_CMD:-java -jar sdks/java/build/biglybt-sdk.jar}"
GO_CMD="${GO_CMD:-sdks/go/bin/biglybt-sdk}"
RUST_CMD="${RUST_CMD:-sdks/rust/target/release/biglybt-sdk}"
CPP_CMD="${CPP_CMD:-sdks/cpp/build/biglybt-sdk}"

# Sequential clients reuse one endpoint so daemon routing tables do not
# accumulate unreachable contacts from earlier, already exited processes.
CLIENT_PORT=28710

TMP_LOG=$(mktemp -d)
PIDS=()
cleanup() {
    for p in "${PIDS[@]:-}"; do
        kill "$p" 2>/dev/null || true
    done
    rm -rf "$TMP_LOG"
}
trap cleanup EXIT

PASS=0
FAIL=0

record_pass() { echo "[PASS] $1"; PASS=$((PASS + 1)); }
record_fail() {
    echo "[FAIL] $1"
    [ -n "${2:-}" ] && echo "       Output: $2"
    FAIL=$((FAIL + 1))
}

get_cmd() {
    case "$1" in
        java) echo "$JAVA_CMD" ;;
        go)   echo "$GO_CMD" ;;
        rust) echo "$RUST_CMD" ;;
        cpp)  echo "$CPP_CMD" ;;
    esac
}

get_port() {
    case "$1" in
        java) echo "27881" ;;
        go)   echo "27882" ;;
        rust) echo "27883" ;;
        cpp)  echo "27884" ;;
    esac
}

LANGS=(java go rust cpp)

echo "================================================================"
echo "BiglyBT 4-Language Final Cross-Interop Verification Suite"
echo "================================================================"

echo "--- Starting daemons (Java:27881, Go:27882, Rust:27883, C++:27884, duration=240s) ---"
$JAVA_CMD daemon --port 27881 --network 4 --duration 240 > "$TMP_LOG/d_java.log" 2>&1 & PIDS+=($!)
$GO_CMD   daemon --port 27882 --network 4 --duration 240 > "$TMP_LOG/d_go.log"   2>&1 & PIDS+=($!)
$RUST_CMD daemon --port 27883 --network 4 --duration 240 > "$TMP_LOG/d_rust.log" 2>&1 & PIDS+=($!)
$CPP_CMD  daemon --port 27884 --network 4 --duration 240 > "$TMP_LOG/d_cpp.log"  2>&1 & PIDS+=($!)
sleep 2

echo ""
echo "=== 1. Mesh PING Matrix (12 pairs) ==="
for src in "${LANGS[@]}"; do
    scmd=$(get_cmd "$src")
    for dst in "${LANGS[@]}"; do
        [ "$src" = "$dst" ] && continue
        dp=$(get_port "$dst")
        out=$(timeout 8 $scmd ping --port "$CLIENT_PORT" --bootstrap "127.0.0.1:${dp}" --network 4 2>&1)
        if [ $? -eq 0 ]; then
            record_pass "PING $src -> $dst (:$dp)"
        else
            record_fail "PING $src -> $dst (:$dp)" "$(echo "$out" | tr '\n' ' ')"
        fi
    done
done

echo ""
echo "=== 2. DDB Cross-Language Put/Get ==="
out=$(timeout 12 $GO_CMD ddb-put --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27881 --key "final-go-key" --value "hello-from-go-final" --network 4 2>&1)
if [ $? -eq 0 ]; then
    record_pass "DDB PUT go -> java"
else
    record_fail "DDB PUT go -> java" "$(echo "$out" | tr '\n' ' ')"
fi
for r in rust cpp go java; do
    out=$(timeout 12 $(get_cmd "$r") ddb-get --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27881 --key "final-go-key" --network 4 2>&1)
    if echo "$out" | grep -q "hello-from-go-final"; then
        record_pass "DDB GET $r <- java (hello-from-go-final)"
    else
        record_fail "DDB GET $r <- java" "$(echo "$out" | tr '\n' ' ')"
    fi
done

out=$(timeout 12 $CPP_CMD ddb-put --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27883 --key "final-cpp-key" --value "hello-from-cpp-final" --network 4 2>&1)
if [ $? -eq 0 ]; then
    record_pass "DDB PUT cpp -> rust"
else
    record_fail "DDB PUT cpp -> rust" "$(echo "$out" | tr '\n' ' ')"
fi
for r in java go cpp rust; do
    out=$(timeout 12 $(get_cmd "$r") ddb-get --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27883 --key "final-cpp-key" --network 4 2>&1)
    if echo "$out" | grep -q "hello-from-cpp-final"; then
        record_pass "DDB GET $r <- rust (hello-from-cpp-final)"
    else
        record_fail "DDB GET $r <- rust" "$(echo "$out" | tr '\n' ' ')"
    fi
done

echo ""
echo "=== 3. Torrent Ratings (azrating) Cross-Language ==="
IH="0123456789abcdef0123456789abcdef01234567"
out=$(timeout 12 $RUST_CMD rating-put --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27881 --infohash "$IH" --score 5 --nick "RustTester" --comment "Great from Rust" --network 4 2>&1)
if [ $? -eq 0 ]; then record_pass "RATING PUT rust -> java (5)"; else record_fail "RATING PUT rust -> java" "$(echo "$out" | tr '\n' ' ')"; fi
out=$(timeout 12 $GO_CMD rating-put --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27881 --infohash "$IH" --score 4 --nick "GoTester" --comment "Solid from Go" --network 4 2>&1)
if [ $? -eq 0 ]; then record_pass "RATING PUT go -> java (4)"; else record_fail "RATING PUT go -> java" "$(echo "$out" | tr '\n' ' ')"; fi
for r in cpp java go rust; do
    out=$(timeout 12 $(get_cmd "$r") rating-get --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27881 --infohash "$IH" --network 4 2>&1)
    if echo "$out" | grep -q "RustTester" && echo "$out" | grep -q "GoTester" && echo "$out" | grep -q "4.5"; then
        record_pass "RATING GET $r <- java (count=2, mean=4.5)"
    else
        record_fail "RATING GET $r <- java (expected count=2, mean=4.5)" "$(echo "$out" | tr '\n' ' ')"
    fi
done

echo ""
echo "=== 4. Torrent Tag Exchange (az:rcm:assoc:) Cross-Language ==="
out=$(timeout 12 $CPP_CMD tags-put --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27882 --infohash "$IH" --title "Ubuntu 24.04" --tags "linux,iso,opensource" --network 4 2>&1)
if [ $? -eq 0 ]; then record_pass "TAGS PUT cpp -> go"; else record_fail "TAGS PUT cpp -> go" "$(echo "$out" | tr '\n' ' ')"; fi
for r in java rust cpp go; do
    out=$(timeout 12 $(get_cmd "$r") tags-get --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27882 --infohash "$IH" --network 4 2>&1)
    if echo "$out" | grep -q "linux" && echo "$out" | grep -q "iso" && echo "$out" | grep -q "opensource"; then
        record_pass "TAGS GET $r <- go (linux, iso, opensource)"
    else
        record_fail "TAGS GET $r <- go" "$(echo "$out" | tr '\n' ' ')"
    fi
done

echo ""
echo "=== 5. Community Chat (azmsgsync) 12/12 Pull-Sync Matrix ==="
CHAN="BiglyBT: Interop: Final"
CPORT=27901
for sender in "${LANGS[@]}"; do
    scmd=$(get_cmd "$sender")
    $scmd chat-send --port $CPORT --bootstrap "127.0.0.1:$CPORT" --channel "$CHAN" --nick "$sender" --msg "Hello from $sender" --wait 12 --network 4 > "$TMP_LOG/cs_$sender.log" 2>&1 &
    SPID=$!
    PIDS+=($SPID)
    sleep 1.5
    for receiver in "${LANGS[@]}"; do
        [ "$sender" = "$receiver" ] && continue
        out=$(timeout 10 $(get_cmd "$receiver") chat-sync --port "$CLIENT_PORT" --bootstrap "127.0.0.1:$CPORT" --peer "127.0.0.1:$CPORT" --channel "$CHAN" --wait 2 --network 4 2>&1)
        if echo "$out" | grep -q "Hello from $sender"; then
            record_pass "CHAT SYNC $sender -> $receiver"
        else
            record_fail "CHAT SYNC $sender -> $receiver" "$(echo "$out" | tr '\n' ' ')"
        fi
    done
    kill $SPID 2>/dev/null || true
    wait $SPID 2>/dev/null || true
    CPORT=$((CPORT + 1))
done

echo ""
echo "=== 6. Per-Torrent Comment Channel Cross-Language ==="
TCHAN="Download: Ubuntu 24.04 {0123456789ABCDEF0123456789ABCDEF01234567}"
$JAVA_CMD chat-send --port 27920 --bootstrap 127.0.0.1:27920 --channel "$TCHAN" --nick "java-reviewer" --msg "Verified Ubuntu checksum" --wait 15 --network 4 > "$TMP_LOG/tchan_java.log" 2>&1 &
TPID=$!
PIDS+=($TPID)
sleep 1.5
for receiver in rust cpp go; do
    out=$(timeout 10 $(get_cmd "$receiver") chat-sync --port "$CLIENT_PORT" --bootstrap 127.0.0.1:27920 --peer 127.0.0.1:27920 --channel "$TCHAN" --wait 2 --network 4 2>&1)
    if echo "$out" | grep -q "Verified Ubuntu checksum"; then
        record_pass "TORRENT COMMENT java -> $receiver"
    else
        record_fail "TORRENT COMMENT java -> $receiver" "$(echo "$out" | tr '\n' ' ')"
    fi
done
kill $TPID 2>/dev/null || true
wait $TPID 2>/dev/null || true

echo ""
echo "================================================================"
echo "FINAL SUMMARY: $PASS PASSED, $FAIL FAILED"
echo "================================================================"
exit $(( FAIL > 0 ? 1 : 0 ))
