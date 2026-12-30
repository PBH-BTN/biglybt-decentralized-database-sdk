#!/usr/bin/env bash
set -u

JAVA_CMD="java -jar /working_dir/c_3b74ca0de1abf4c0/sdks/java/build/biglybt-sdk.jar"
GO_CMD="/working_dir/c_3b74ca0de1abf4c0/sdks/go/bin/biglybt-sdk"
RUST_CMD="/working_dir/c_3b74ca0de1abf4c0/sdks/rust/target/release/biglybt-sdk"
CPP_CMD="/working_dir/c_3b74ca0de1abf4c0/sdks/cpp/build/biglybt-sdk"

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

record_pass() {
    echo "[PASS] $1"
    PASS=$((PASS + 1))
}

record_fail() {
    echo "[FAIL] $1"
    if [ -n "${2:-}" ]; then
        echo "       Output: $2"
    fi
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
        java) echo "26881" ;;
        go)   echo "26882" ;;
        rust) echo "26883" ;;
        cpp)  echo "26884" ;;
    esac
}

echo "================================================================"
echo "BiglyBT 4-Language Cross-Interop Local UDP Test Suite"
echo "================================================================"

echo ""
echo "--- Starting daemons (Java:26881, Go:26882, Rust:26883, C++:26884) ---"
$JAVA_CMD daemon --port 26881 --network 4 --duration 120 > "$TMP_LOG/d_java.log" 2>&1 & PIDS+=($!)
$GO_CMD   daemon --port 26882 --network 4 --duration 120 > "$TMP_LOG/d_go.log"   2>&1 & PIDS+=($!)
$RUST_CMD daemon --port 26883 --network 4 --duration 120 > "$TMP_LOG/d_rust.log" 2>&1 & PIDS+=($!)
$CPP_CMD  daemon --port 26884 --network 4 --duration 120 > "$TMP_LOG/d_cpp.log"  2>&1 & PIDS+=($!)
sleep 2

echo ""
echo "=== 1. Mesh PING Matrix (12 cross-language pairs) ==="
LANGS=(java go rust cpp)
for src in "${LANGS[@]}"; do
    src_cmd=$(get_cmd "$src")
    for dst in "${LANGS[@]}"; do
        if [ "$src" = "$dst" ]; then continue; fi
        dst_port=$(get_port "$dst")
        out=$(timeout 10 $src_cmd ping --bootstrap "127.0.0.1:${dst_port}" --network 4 2>&1)
        rc=$?
        if [ $rc -eq 0 ]; then
            record_pass "PING $src -> $dst (:$dst_port)"
        else
            record_fail "PING $src -> $dst (:$dst_port) [rc=$rc]" "$(echo "$out" | tr '\n' ' ')"
        fi
    done
done

echo ""
echo "=== 2. DDB Cross-Language Put/Get ==="
# Go puts -> Java daemon; Rust & C++ get
out=$(timeout 10 $GO_CMD ddb-put --bootstrap 127.0.0.1:26881 --key "interop-go-key" --value "hello-from-go" --network 4 2>&1)
rc=$?
if [ $rc -eq 0 ]; then
    record_pass "DDB PUT go -> java"
else
    record_fail "DDB PUT go -> java [rc=$rc]" "$(echo "$out" | tr '\n' ' ')"
fi

for reader in rust cpp java; do
    rcmd=$(get_cmd "$reader")
    out=$(timeout 12 $rcmd ddb-get --bootstrap 127.0.0.1:26881 --key "interop-go-key" --network 4 2>&1)
    if echo "$out" | grep -q "hello-from-go"; then
        record_pass "DDB GET $reader <- java (hello-from-go)"
    else
        record_fail "DDB GET $reader <- java (expected hello-from-go)" "$(echo "$out" | tr '\n' ' ')"
    fi
done

# C++ puts -> Rust daemon; Java & Go get
out=$(timeout 10 $CPP_CMD ddb-put --bootstrap 127.0.0.1:26883 --key "interop-cpp-key" --value "hello-from-cpp" --network 4 2>&1)
rc=$?
if [ $rc -eq 0 ]; then
    record_pass "DDB PUT cpp -> rust"
else
    record_fail "DDB PUT cpp -> rust [rc=$rc]" "$(echo "$out" | tr '\n' ' ')"
fi

for reader in java go rust; do
    rcmd=$(get_cmd "$reader")
    out=$(timeout 12 $rcmd ddb-get --bootstrap 127.0.0.1:26883 --key "interop-cpp-key" --network 4 2>&1)
    if echo "$out" | grep -q "hello-from-cpp"; then
        record_pass "DDB GET $reader <- rust (hello-from-cpp)"
    else
        record_fail "DDB GET $reader <- rust (expected hello-from-cpp)" "$(echo "$out" | tr '\n' ' ')"
    fi
done

echo ""
echo "=== 3. Torrent Ratings (azrating) Cross-Language ==="
IH="0123456789abcdef0123456789abcdef01234567"
out=$(timeout 10 $RUST_CMD rating-put --bootstrap 127.0.0.1:26881 --infohash "$IH" --score 5 --nick "RustTester" --comment "Great torrent from Rust" --network 4 2>&1)
if [ $? -eq 0 ]; then
    record_pass "RATING PUT rust -> java (score=5)"
else
    record_fail "RATING PUT rust -> java" "$(echo "$out" | tr '\n' ' ')"
fi

out=$(timeout 10 $GO_CMD rating-put --bootstrap 127.0.0.1:26881 --infohash "$IH" --score 4 --nick "GoTester" --comment "Solid from Go" --network 4 2>&1)
if [ $? -eq 0 ]; then
    record_pass "RATING PUT go -> java (score=4)"
else
    record_fail "RATING PUT go -> java" "$(echo "$out" | tr '\n' ' ')"
fi

for reader in cpp java; do
    rcmd=$(get_cmd "$reader")
    out=$(timeout 12 $rcmd rating-get --bootstrap 127.0.0.1:26881 --infohash "$IH" --network 4 2>&1)
    if echo "$out" | grep -q "RustTester" && echo "$out" | grep -q "GoTester" && echo "$out" | grep -q "4.5"; then
        record_pass "RATING GET $reader <- java (both entries + mean 4.5)"
    else
        record_fail "RATING GET $reader <- java (expected RustTester + GoTester + 4.5)" "$(echo "$out" | tr '\n' ' ')"
    fi
done

echo ""
echo "=== 4. Torrent Tag Exchange (az:rcm:assoc:) Cross-Language ==="
out=$(timeout 10 $CPP_CMD tags-put --bootstrap 127.0.0.1:26882 --infohash "$IH" --title "Ubuntu 24.04" --tags "linux,iso,opensource" --network 4 2>&1)
if [ $? -eq 0 ]; then
    record_pass "TAGS PUT cpp -> go"
else
    record_fail "TAGS PUT cpp -> go" "$(echo "$out" | tr '\n' ' ')"
fi

for reader in java rust; do
    rcmd=$(get_cmd "$reader")
    out=$(timeout 12 $rcmd tags-get --bootstrap 127.0.0.1:26882 --infohash "$IH" --network 4 2>&1)
    if echo "$out" | grep -q "linux" && echo "$out" | grep -q "iso" && echo "$out" | grep -q "opensource"; then
        record_pass "TAGS GET $reader <- go (linux, iso, opensource)"
    else
        record_fail "TAGS GET $reader <- go (expected linux, iso, opensource)" "$(echo "$out" | tr '\n' ' ')"
    fi
done

echo ""
echo "=== 5. Community Chat (azmsgsync) Cross-Language ==="
CHAN="BiglyBT: Interop: Test"
$JAVA_CMD daemon --port 26891 --network 4 --channel "$CHAN" --duration 120 > "$TMP_LOG/d_chat_java.log" 2>&1 & PIDS+=($!)
sleep 1.5

for sender in go rust cpp; do
    scmd=$(get_cmd "$sender")
    out=$(timeout 10 $scmd chat-send --bootstrap 127.0.0.1:26891 --peer 127.0.0.1:26891 --channel "$CHAN" --nick "${sender}-bot" --msg "Hello from ${sender}!" --wait 1 --network 4 2>&1)
    if [ $? -eq 0 ]; then
        record_pass "CHAT SEND $sender -> java:26891"
    else
        record_fail "CHAT SEND $sender -> java:26891" "$(echo "$out" | tr '\n' ' ')"
    fi
done

sleep 1
for reader in java go rust cpp; do
    rcmd=$(get_cmd "$reader")
    out=$(timeout 12 $rcmd chat-sync --bootstrap 127.0.0.1:26891 --peer 127.0.0.1:26891 --channel "$CHAN" --wait 2 --network 4 2>&1)
    found_go=$(echo "$out" | grep -c "Hello from go!" || true)
    found_rust=$(echo "$out" | grep -c "Hello from rust!" || true)
    found_cpp=$(echo "$out" | grep -c "Hello from cpp!" || true)
    if [ "$found_go" -ge 1 ] && [ "$found_rust" -ge 1 ] && [ "$found_cpp" -ge 1 ]; then
        record_pass "CHAT SYNC $reader <- java:26891 (all 3 msgs verified)"
    else
        record_fail "CHAT SYNC $reader <- java:26891 (go=$found_go rust=$found_rust cpp=$found_cpp)" "$(echo "$out" | tr '\n' ' ')"
    fi
done

echo ""
echo "=== 5b. Per-Torrent Comment Channel Cross-Language ==="
TCHAN="Download: Ubuntu 24.04 {0123456789ABCDEF0123456789ABCDEF01234567}"
$GO_CMD daemon --port 26892 --network 4 --channel "$TCHAN" --duration 60 > "$TMP_LOG/d_tchan_go.log" 2>&1 & PIDS+=($!)
sleep 1
out=$(timeout 10 $JAVA_CMD chat-send --bootstrap 127.0.0.1:26892 --peer 127.0.0.1:26892 --channel "$TCHAN" --nick "java-reviewer" --msg "Verified checksum OK" --wait 1 --network 4 2>&1)
if [ $? -eq 0 ]; then
    record_pass "TORRENT COMMENT SEND java -> go:26892"
else
    record_fail "TORRENT COMMENT SEND java -> go:26892" "$(echo "$out" | tr '\n' ' ')"
fi
sleep 1
out=$(timeout 12 $RUST_CMD chat-sync --bootstrap 127.0.0.1:26892 --peer 127.0.0.1:26892 --channel "$TCHAN" --wait 2 --network 4 2>&1)
if echo "$out" | grep -q "Verified checksum OK"; then
    record_pass "TORRENT COMMENT SYNC rust <- go:26892"
else
    record_fail "TORRENT COMMENT SYNC rust <- go:26892" "$(echo "$out" | tr '\n' ' ')"
fi

echo ""
echo "================================================================"
echo "SUMMARY: $PASS PASSED, $FAIL FAILED"
echo "================================================================"
exit $(( FAIL > 0 ? 1 : 0 ))
