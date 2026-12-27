#!/bin/bash
# 部署后权限验证：检查 ClawRDP 的屏幕录制授权是否真实有效。
# 用法: scripts/verify-permissions.sh
# 判定逻辑：
#   1. 记录 probe 前的诊断日志行数
#   2. 跑一次 probe（触发视频会话 → startVideo 的 preflight 检查）
#   3. 权限失效时应用会写 "preflight=false" + "SCShareableContent FAILED"（测试图案）
#      权限正常时无任何新日志条目，且 probe 收到真实帧

set -uo pipefail
LOG="$HOME/Library/Application Support/ClawRDP/capture-debug.log"
CORE_DIR="$(cd "$(dirname "$0")/../core" 2>/dev/null && pwd)"
cd "$CORE_DIR" || exit 1
export RUSTUP_HOME="/Users/mini/DevHome/ClawRDP/toolchains/rustup"
export CARGO_HOME="/Users/mini/DevHome/ClawRDP/toolchains/cargo"
export PATH="/Users/mini/DevHome/ClawRDP/toolchains/cargo/bin:$PATH"

BEFORE=$(wc -l < "$LOG" 2>/dev/null || echo 0)
PROBE_OUT=$(CLAWRDP_PASSWORD="${CLAWRDP_PASSWORD:-Welcome.z12345}" \
  ./target/release/examples/probe 127.0.0.1:3389 mini 1280x800 --mobile 4 2>&1 | tail -2)

NEW_ENTRIES=""
[ -f "$LOG" ] && NEW_ENTRIES=$(tail -n +"$((BEFORE + 1))" "$LOG" 2>/dev/null)

if echo "$NEW_ENTRIES" | grep -q "preflight=false"; then
    echo "❌ 屏幕录制授权失效（preflight=false，远程看到的是测试图案）"
    echo "   修复：Mac 菜单栏 ClawRDP 图标 → Setup Guide → 点击授权按钮 → 系统设置打开开关 → 退出并重开"
    exit 1
fi
if echo "$PROBE_OUT" | grep -q "PASS"; then
    echo "✅ 屏幕录制授权有效（采集正常，真实桌面帧已验证）"
    exit 0
fi
echo "❌ 视频管线异常（probe 未通过）"
echo "$PROBE_OUT" | head -3
exit 1
