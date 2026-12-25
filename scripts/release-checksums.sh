#!/usr/bin/env bash
# 发布校验和生成/验证：scripts/release-checksums.sh dist [generate|verify]
set -euo pipefail
DIR="${1:-dist}"
MODE="${2:-generate}"
mkdir -p "$DIR"
case "$MODE" in
  generate)
    files=$(find "$DIR" -maxdepth 1 -type f \( -name '*.tar.gz' -o -name '*.zip' \) -print | sort)
    [ -n "$files" ] || { echo "no release artifacts found in $DIR" >&2; exit 1; }
    (cd "$DIR" && sha256sum $(basename -a $files) > SHA256SUMS)
    echo "generated $DIR/SHA256SUMS"
    cat "$DIR/SHA256SUMS"
    ;;
  verify)
    (cd "$DIR" && sha256sum -c SHA256SUMS)
    ;;
  *)
    echo "usage: $0 dist [generate|verify]" >&2
    exit 2
    ;;
esac
