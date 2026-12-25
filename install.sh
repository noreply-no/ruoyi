#!/usr/bin/env sh
# ruoyi（若依）一键安装脚本
# 支持 Linux / macOS / Windows Git Bash（WSL 环境按 Linux 处理）。
#
# 安装方式（二选一，优先预编译二进制，其次本地 cargo 源码构建）：
#   1) 预编译二进制：设置 RUOYI_BINARY_URL 指向 ruoyi 可执行文件（或 tar.gz 包）
#        RUOYI_BINARY_URL=https://example.com/ruoyi-linux-x86_64 sh install.sh
#   2) 源码构建：宿主机已安装 Rust 工具链（cargo），脚本自动 cargo build --release -p ruoyi-cli
#
# 常用环境变量：
#   RUOYI_INSTALL_DIR   安装目录（默认 /usr/local/bin，不可写时回退 ~/.local/bin）
#   RUOYI_VERSION       记录安装版本（默认读取二进制 `ruoyi version`）
#   RUOYI_SKIP_MIGRATE  设为 1 跳过首次数据库迁移
#   RUOYI_PG_DSN / DATABASE_URL  外部 PostgreSQL 连接串（用于首次迁移）
set -eu

log() { printf '[ruoyi-install] %s\n' "$*"; }
fail() { printf '[ruoyi-install] ERROR: %s\n' "$*" >&2; exit 1; }

detect_os() {
  case "$(uname -s)" in
    Linux*)  echo "linux" ;;
    Darwin*) echo "darwin" ;;
    MINGW*|MSYS*|CYGWIN*) echo "windows" ;;
    *) echo "unknown" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    *) echo "unknown" ;;
  esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
log "检测到平台：$OS / $ARCH"

# ---------- 选择安装目录 ----------
INSTALL_DIR="${RUOYI_INSTALL_DIR:-/usr/local/bin}"
if [ ! -w "$INSTALL_DIR" ] 2>/dev/null; then
  if [ -z "${RUOYI_INSTALL_DIR:-}" ]; then
    INSTALL_DIR="$HOME/.local/bin"
    log "无 $INSTALL_DIR 写权限，改用 $INSTALL_DIR"
  else
    fail "安装目录不可写：$INSTALL_DIR"
  fi
fi
mkdir -p "$INSTALL_DIR"

# ---------- 获取二进制 ----------
TMPDIR="$(mktemp -d 2>/dev/null || mktemp -d -t ruoyi)"
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

BIN_SRC=""
if [ -n "${RUOYI_BINARY_URL:-}" ]; then
  command -v curl >/dev/null 2>&1 || fail "需要 curl 下载预编译二进制"
  log "下载预编译二进制：$RUOYI_BINARY_URL"
  curl -fsSL "$RUOYI_BINARY_URL" -o "$TMPDIR/ruoyi.download" || fail "下载失败"
  case "$RUOYI_BINARY_URL" in
    *.tar.gz|*.tgz)
      tar -xzf "$TMPDIR/ruoyi.download" -C "$TMPDIR" || fail "解压失败"
      BIN_SRC="$(find "$TMPDIR" -type f \( -name 'ruoyi' -o -name 'ruoyi.exe' \) | head -n 1)"
      ;;
    *)
      BIN_SRC="$TMPDIR/ruoyi.download"
      ;;
  esac
else
  command -v cargo >/dev/null 2>&1 || fail "未找到 cargo，且未设置 RUOYI_BINARY_URL；请先安装 Rust 工具链或提供预编译二进制地址"
  SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
  [ -f "$SCRIPT_DIR/Cargo.toml" ] || fail "当前目录不是 ruoyi 源码根目录（缺少 Cargo.toml）"
  log "使用 cargo 源码构建（release）…"
  (cd "$SCRIPT_DIR" && cargo build --release -p ruoyi-cli --locked) || fail "cargo build 失败"
  if [ "$OS" = "windows" ]; then
    BIN_SRC="$SCRIPT_DIR/target/release/ruoyi.exe"
  else
    BIN_SRC="$SCRIPT_DIR/target/release/ruoyi"
  fi
fi

[ -n "$BIN_SRC" ] && [ -f "$BIN_SRC" ] || fail "未找到构建产物或下载包中的 ruoyi 可执行文件"

# ---------- 安装 ----------
TARGET_NAME="ruoyi"
[ "$OS" = "windows" ] && TARGET_NAME="ruoyi.exe"
install -m 0755 "$BIN_SRC" "$INSTALL_DIR/$TARGET_NAME" 2>/dev/null || {
  cp "$BIN_SRC" "$INSTALL_DIR/$TARGET_NAME"
  chmod 0755 "$INSTALL_DIR/$TARGET_NAME" 2>/dev/null || true
}
log "已安装到 $INSTALL_DIR/$TARGET_NAME"

# ---------- 初始化 .env ----------
ENV_FILE="$(pwd)/.env"
if [ ! -f "$ENV_FILE" ] && [ -f "$(dirname "$0")/.env.example" ]; then
  cp "$(dirname "$0")/.env.example" "$ENV_FILE"
  log "已生成 .env 模板：$ENV_FILE（请填写 DATABASE_URL / RUOYI_JWT_SECRET）"
fi

# ---------- 首次数据库迁移 ----------
if [ "${RUOYI_SKIP_MIGRATE:-0}" != "1" ]; then
  if [ -n "${RUOYI_PG_DSN:-${DATABASE_URL:-}}" ]; then
    log "执行数据库迁移与幂等种子初始化…"
    "$INSTALL_DIR/$TARGET_NAME" migrate || fail "数据库迁移失败（检查连接串与网络）"
  else
    log "未设置 RUOYI_PG_DSN / DATABASE_URL，跳过迁移；配置后执行：ruoyi migrate"
  fi
fi

# ---------- 完成提示 ----------
"$INSTALL_DIR/$TARGET_NAME" version 2>/dev/null || true
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) log "提示：$INSTALL_DIR 不在 PATH 中，请加入 shell 配置后重开终端" ;;
esac
log "安装完成。启动后端：ruoyi serve --addr 127.0.0.1:8080（默认账号 admin / admin123）"
log "前端控制台：cd frontend && npm run dev（或 wrangler deploy 到 Cloudflare Workers）"
