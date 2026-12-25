#!/usr/bin/env bash
# 生成通用核心覆盖率报告（plan.md 第7/10节）：需要 cargo-llvm-cov + llvm-tools-preview。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p coverage
if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
  echo "cargo-llvm-cov 未安装：cargo install cargo-llvm-cov --locked" >&2
  exit 1
fi
cargo llvm-cov --workspace --all-targets --lcov --output-path coverage/lcov.info --summary-only 2>&1 | tee coverage/summary.txt
