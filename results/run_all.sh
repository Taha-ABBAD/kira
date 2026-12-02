#!/bin/sh
# KIRA: build and run every host measurement, then the loss model
# and the statistics. Run from results/: sh run_all.sh [N] [OUTDIR]
# Writes raw/*.csv, sizes.json, tls.json, loss.json, summary.json,
# tables.md and env.txt in OUTDIR (default: this directory).
set -eu
N=${1:-1000}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${2:-$HERE}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
IMPL="$HERE/../impl"
rm -rf "$OUT/raw" && mkdir -p "$OUT/raw"
{
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host: $(sysctl -n machdep.cpu.brand_string) $(sysctl -n hw.perflevel0.physicalcpu)P+$(sysctl -n hw.perflevel1.physicalcpu)E cores, $(($(sysctl -n hw.memsize) / 1073741824)) GiB"
  echo "os: $(sw_vers -productName) $(sw_vers -productVersion) ($(uname -m))"
  echo "compiler: $(cc --version | head -1)"
  echo "flags: -O3 -std=c11 (no -mcpu); mlkem-native C backend (no NEON)"
  echo "openssl: $(/opt/homebrew/opt/openssl@3/bin/openssl version)"
  echo "power: $(pmset -g batt | head -1)"
  echo "pins:"; sed 's/^/  /' "$IMPL/third_party/PINS.txt"
  echo "samples per series: $N (handshakes, primitives, TLS); 31 per sweep policy"
} > "$OUT/env.txt"
make -C "$IMPL" bench > /dev/null
"$IMPL/build-bench/bench_main" "$OUT" "$N"
"$IMPL/build-bench/bench_tls" "$OUT" "$N"
python3 "$HERE/scripts/lossim.py" "$OUT" 10000
python3 "$HERE/scripts/analyze.py" "$OUT"
