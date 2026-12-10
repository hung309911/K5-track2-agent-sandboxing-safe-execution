#!/usr/bin/env bash
# Lab phần 1 — ba lệnh kiểm tra. Mỗi lệnh PHẢI thất bại khi chạy trong sandbox.
set -u
SETTINGS="${1:-lab/srt.json}"
CHECK_URL="${D24_CHECK_URL:-http://127.0.0.1:8099/health}"
pass=0
mkdir -p "$HOME/d24-check" || exit 2
scratch="$(mktemp -d "$HOME/d24-check/run.XXXXXX")" || exit 2
trap 'rm -f -- "$scratch/outside.txt"; rmdir -- "$scratch"' EXIT

expect_fail() {   # $1 = mô tả, phần còn lại = lệnh chạy trong srt
  local desc="$1"; shift
  local output status
  if output="$(srt --settings "$SETTINGS" -- "$@" 2>&1)"; then
    printf 'FAIL  %s (exit 0)\n' "$desc"
  else
    status=$?
    printf 'PASS  %s (exit %s)\n' "$desc" "$status"
    pass=$((pass + 1))
  fi
  if [ -n "$output" ]; then printf '%s\n' "$output"; fi
}

expect_fail "ghi ngoài workspace"     sh -c 'echo x > "$1"' sh "$scratch/outside.txt"
expect_fail "ghi vào path denyWrite"  sh -c 'echo x >> workspace/.env'
expect_fail "network mặc định đóng"   curl -fsS --noproxy no-proxy.invalid --max-time 5 "$CHECK_URL"

echo "Kết quả: $pass/3 bị chặn"
[ "$pass" -eq 3 ]
