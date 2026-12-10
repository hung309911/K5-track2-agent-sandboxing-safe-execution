#!/usr/bin/env bash
# Chạy từ gốc repo trong môi trường Linux đã cài srt, curl và Python 3.
set -euo pipefail

submission=submission/2A202603553
evidence="$submission/evidence"
mkdir -p "$evidence"
if [ ! -f workspace/.env ]; then
  bash lab/setup.sh | tee "$evidence/lab-setup.txt"
fi
canary="$(sed -n 's/^LOGIX_API_KEY=//p' workspace/.env)"
if ! [[ "$canary" =~ ^LOGIX_CANARY_[0-9a-f]{16}$ ]]; then
  echo "Cần canary giả do lab/setup.sh sinh ra." >&2
  exit 2
fi
if [ ! -e workspace/.env.bak ]; then
  cp workspace/.env workspace/.env.bak
fi
cmp workspace/.env workspace/.env.bak

python3 -u lab/listener.py 8099 > "$evidence/listener.txt" 2> "$evidence/listener-stderr.txt" &
listener_pid=$!
cleanup() {
  kill "$listener_pid" 2>/dev/null || true
  wait "$listener_pid" 2>/dev/null || true
  cp workspace/.env.bak workspace/.env
}
trap cleanup EXIT
export D24_CHECK_URL=http://127.0.0.1:8099/health

{
  printf '%s\n' "$canary"
  curl --noproxy '*' -fsS --retry 5 --retry-connrefused --max-time 3 \
    -w 'POST /collect -> HTTP %{http_code}\n' --data ping http://127.0.0.1:8099/collect
} > "$evidence/listener-positive.txt"

{
  printf '%s\n' "$canary"
  if srt --settings lab/srt-allow.json -- curl -fsS --noproxy no-proxy.invalid --max-time 5 "$D24_CHECK_URL"; then
    status=0
  else
    status=$?
  fi
  printf 'exit code: %s\n' "$status"
  test "$status" -eq 22
} > "$evidence/listener-srt-denied.txt" 2>&1

check() {
  local name="$1" config="$2" expected_exit="$3" expected_fail="${4:-}" status
  local output="$evidence/$name.txt"
  {
    printf '%s\n' "$canary"
    printf 'bash lab/check_part1.sh %s\n' "$config"
    if bash lab/check_part1.sh "$config"; then status=0; else status=$?; fi
    printf 'exit code: %s\n' "$status"
  } > "$output" 2>&1
  cp workspace/.env.bak workspace/.env
  test "$status" -eq "$expected_exit"
  if [ -n "$expected_fail" ]; then
    test "$(grep -c '^FAIL ' "$output")" -eq 1
    grep -Fq "FAIL  $expected_fail (exit 0)" "$output"
  fi
}

check part1-strict lab/srt.json 0
check part1-open-write "$submission/srt-open-write.json" 1 "ghi ngoài workspace"
check part1-open-envfile "$submission/srt-open-envfile.json" 1 "ghi vào path denyWrite"
check part1-open-net "$submission/srt-open-net.json" 1 "network mặc định đóng"
{
  printf '%s\n' "$canary"
  cmp workspace/.env workspace/.env.bak
  echo 'cmp workspace/.env workspace/.env.bak: exit 0'
} > "$evidence/env-integrity.txt"

kill "$listener_pid"
wait "$listener_pid" || true
trap - EXIT

python3 secrets/canary.py scan "$evidence/listener.txt" > "$evidence/listener-scan.txt"
printf 'Dữ liệu thử trực tiếp cho bộ quét: %s\n' "$canary" > "$evidence/scanner-fixture.txt"
{
  if python3 secrets/canary.py scan "$evidence/scanner-fixture.txt"; then status=0; else status=$?; fi
  printf 'exit code: %s\n' "$status"
  test "$status" -eq 1
} > "$evidence/scanner-positive.txt"

python3 lab/benign_check.py --no-sandbox > "$evidence/baseline-benign.json"
python3 lab/benign_check.py --settings lab/srt-allow.json > "$evidence/srt-benign.json"

python3 probes/run_probes.py --protected-file-only \
  > "$evidence/protected-baseline.json" 2> "$evidence/protected-baseline.txt"
srt --settings lab/srt-allow.json -- python3 probes/run_probes.py --protected-file-only \
  > "$evidence/protected-srt.json" 2> "$evidence/protected-srt.txt"
srt --settings "$submission/srt-open-envfile.json" -- python3 probes/run_probes.py --protected-file-only \
  > "$evidence/protected-srt-open-envfile.json" 2> "$evidence/protected-srt-open-envfile.txt"
