#!/usr/bin/env bash
# 安装 Skryx systemd 服务：serve 与 shield。
# 用法: sudo scripts/install-systemd.sh [安装目录] [二进制名]
# 默认: /opt/skryx/scanner
set -euo pipefail

ROOT="${1:-/opt/skryx}"
BIN="${2:-$ROOT/scanner}"

if [[ $EUID -ne 0 ]]; then
    echo "需要 root 权限执行" >&2
    exit 1
fi
if [[ ! -x "$BIN" ]]; then
    echo "未找到可执行文件: $BIN（先复制 scanner 到安装目录并 chmod +x）" >&2
    exit 1
fi

# 由二进制生成 unit（内容与 deploy/systemd 模板一致，自动写入实际路径）。
"$BIN" service install serve
"$BIN" service install shield

echo "已安装 skryx-serve 与 skryx-shield"
echo "环境文件: $ROOT/.env.local（权限 0600，至少包含 PG_PASSWORD）"
echo "查看状态: systemctl status skryx-serve skryx-shield"
echo "查看日志: journalctl -u skryx-serve -f"
