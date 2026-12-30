#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

rm -rf build
mkdir -p build/classes

SOURCES=$(find src/main/java -name '*.java' | sort)
javac --release 17 -encoding UTF-8 -d build/classes $SOURCES

jar cfe build/biglybt-sdk.jar com.biglybt.sdk.SdkCli -C build/classes .
echo "Built: $SCRIPT_DIR/build/biglybt-sdk.jar"
