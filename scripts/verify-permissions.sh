#!/bin/bash
# 部署后权限验证：屏幕录制 + 辅助功能 两项都必须真实有效。
# 用法: scripts/verify-permissions.sh
# 原理: 连接一次 probe 触发视频会话和 startInput，同时抓实时日志：
#   - 屏幕录制失效 → 应用写 "preflight=false"（远程显示测试图案）
#   - 辅助功能失效 → 应用写 "Accessibility not granted"（远程无法操作键鼠）

set -uo pipefail
LOG="$HOME/Library/Application Support/ClawRDP/capture-debug.log"
CORE_DIR="$(cd "$(dirname "$0")/../core" 2>/dev/null && pwd)"
cd "$CORE_DIR" || exit 1
export RUSTUP_HOME="/Users/mini/DevHome/ClawRDP/toolchains/rustup"
export CARGO_HOME="/Users/mini/DevHome/ClawRDP/toolchains/cargo"
export PATH="/Users/mini/DevHome/ClawRDP/toolchains/cargo/bin:$PATH"

CAP=/tmp/verify-perms.log; : > "$CAP"
log stream --style compact --level info --predicate 'process == "ClawRDP"' > "$CAP" 2>&1 &
LPID=$!
sleep 2

BEFORE=$(wc -l < "$LOG" 2>/dev/null || echo 0)
PROBE_OUT=$(CLAWRDP_PASSWORD="${CLAWRDP_PASSWORD:-Welcome.z12345}" \
  ./target/release/examples/probe 127.0.0.1:3389 mini 1280x800 --mobile 4 2>&1 | tail -2)
sleep 2
kill "$LPID" 2>/dev/null; wait "$LPID" 2>/dev/null

NEW_ENTRIES=""
[ -f "$LOG" ] && NEW_ENTRIES=$(tail -n +"$((BEFORE + 1))" "$LOG" 2>/dev/null)

FAIL=0
if echo "$NEW_ENTRIES" | grep -q "preflight=false"; then
    echo "❌ 屏幕录制授权失效（远程看到的是测试图案）"
    FAIL=1
fi
if grep -q "Accessibility not granted" "$CAP"; then
    echo "❌ 辅助功能授权失效（远程无法操作键盘鼠标）"
    FAIL=1
fi
if [ "$FAIL" = 1 ]; then
    echo "   修复：Mac 菜单栏 ClawRDP 图标 → Setup Guide → 对应步骤点按钮 → 系统设置打开 ClawRDP 开关 → 退出并重开"
    exit 1
fi
echo "$PROBE_OUT" | grep -q "PASS" || { echo "❌ 视频管线异常（probe 未通过）"; echo "$PROBE_OUT" | head -2; exit 1; }
echo "✅ 屏幕录制授权有效 · ✅ 辅助功能授权有效（键鼠可操作）"
exit 0
