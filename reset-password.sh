#!/usr/bin/env sh
# ruoyi（若依）口令重置脚本：直接更新 PostgreSQL 中指定用户的口令（PBKDF2）。
# 用法：
#   sh reset-password.sh <username> <new-password>
#   RUOYI_PG_DSN="postgres://..." sh reset-password.sh admin NewPass123
set -eu
USER_NAME="${1:-admin}"
NEW_PASS="${2:-}"
if [ -z "$NEW_PASS" ]; then
  printf '用法：sh reset-password.sh <username> <new-password>\n' >&2
  exit 1
fi
if [ -x "./target/release/ruoyi" ]; then
  BIN="./target/release/ruoyi"
elif command -v ruoyi >/dev/null 2>&1; then
  BIN="ruoyi"
else
  printf '未找到 ruoyi 可执行文件：请先 cargo build --release -p ruoyi-cli 或安装 ruoyi\n' >&2
  exit 1
fi
if [ -n "${RUOYI_PG_DSN:-}" ]; then
  "$BIN" reset-password --username "$USER_NAME" --password "$NEW_PASS" --pg-dsn "$RUOYI_PG_DSN"
else
  "$BIN" reset-password --username "$USER_NAME" --password "$NEW_PASS"
fi
