#!/usr/bin/env bash
# Tests everything, then times a whole photo. Keeps a full log next to the results.
#
#   scripts/bench.sh                     1080 px photo with 1, 2, 3 and 4 tiles at once
#   scripts/bench.sh -w 2                only 2 tiles at once
#   scripts/bench.sh -s photo12mp -w 3   12-megapixel photo (about 10 times the work)
#   scripts/bench.sh -s gpu64 -g         NVIDIA GPU build (see docs/GPU.md)
set -euo pipefail
cd "$(dirname "$0")/.."
size=photo1080; workers=1,2,3,4; tags=""; name=cpu
while getopts "s:w:gh" o; do
  case $o in
    s) size=$OPTARG ;;
    w) workers=$OPTARG ;;
    g) tags=",icicle"; name=gpu ;;
    *) sed -n '2,8p' "$0"; exit 0 ;;
  esac
done
case $size in photo1080 | gpu64 | photo12mp) ;; *) echo "Size must be photo1080, gpu64 or photo12mp" >&2; exit 1 ;; esac

echo "1/2  Running all tests on a small image..."
go test ${tags:+-tags=${tags#,}} ./... -count=1 > /tmp/photognark-tests.log 2>&1 \
  || { grep -E '^(---|FAIL|#)|_test.go' /tmp/photognark-tests.log | head -30; echo "Tests failed. Full log: /tmp/photognark-tests.log" >&2; exit 1; }
echo "     All tests pass."

mkdir -p bench-results
log="bench-results/$(date +%Y%m%d-%H%M%S)-$size-$name.log"
{ grep -m1 'model name' /proc/cpuinfo || true; grep MemTotal /proc/meminfo || true; go version; git log -1 --format='commit %h %s' || true; } > "$log" 2>&1
echo "2/2  Timing a whole photo ($size, tiles at once: $workers). Close other programs for clean numbers."
status=0
PHOTOGNARK_WORKERS=$workers go test "-tags=$size$tags" ./camera -run TestBenchmarkPhotoGnark -v -count=1 -timeout 240m >> "$log" 2>&1 || status=$?
echo
sed -n 's/^ *bench_test.go:[0-9]*: //p' "$log"
[[ $status == 0 ]] || { echo; grep -m3 -B2 -A3 'panic\|FAIL\|reported there' "$log" || true; echo "The benchmark failed." >&2; }
echo
echo "Full log: $log"
exit $status
