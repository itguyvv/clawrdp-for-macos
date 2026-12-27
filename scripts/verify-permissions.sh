#!/bin/bash
# 部署后验证（每次部署必跑）：标识一致 + 代码签名 + 屏幕录制 + 辅助功能。
# 用法: scripts/verify-permissions.sh
#
# 1) 标识/签名一致性：防止 TCC 出现 "系统设置里 ClawRDP 已授权，但应用实际无权限"。
#    macOS TCC 按 bundle ID + 签名（designated requirement，含证书叶子哈希）锚定授权。
#    只要 Info.plist 的 CFBundleIdentifier、codesign 的 Identifier 或签名证书
#    与当前身份不一致，旧的授权记录就不会匹配新进程。
#    - Info.plist CFBundleIdentifier 必须 = dev.clawrdp.ClawRDP
#    - codesign Identifier 必须 = dev.clawrdp.ClawRDP
#    - designated requirement 必须包含 identifier "dev.clawrdp.ClawRDP"
#    - 若本机存在 dev 签名 keychain，证书叶子哈希必须与它一致（避免换证书/退化成 ad-hoc）
# 2) 屏幕录制：新会话不得出现 preflight=false，且 probe 真实出帧 PASS。
# 3) 辅助功能：新会话日志必须出现 "Accessibility granted; input pipeline active"，
#    不得出现 "Accessibility not granted"。

set -uo pipefail
APP="${CLAWRDP_APP:-/Applications/ClawRDP.app}"
EXPECTED_BUNDLE="dev.clawrdp.ClawRDP"
LOG="$HOME/Library/Application Support/ClawRDP/capture-debug.log"
CORE_DIR="$(cd "$(dirname "$0")/../core" 2>/dev/null && pwd)"
cd "$CORE_DIR" || exit 1
export RUSTUP_HOME="/Users/mini/DevHome/ClawRDP/toolchains/rustup"
export CARGO_HOME="/Users/mini/DevHome/ClawRDP/toolchains/cargo"
export PATH="/Users/mini/DevHome/ClawRDP/toolchains/cargo/bin:$PATH"

if [ ! -d "$APP" ]; then
    echo "❌ 找不到应用：$APP"
    exit 1
fi

# ---------- 1. 标识 / 签名一致性 ----------
FAIL=0
PLIST_ID=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Contents/Info.plist" 2>/dev/null || true)
CS_INFO=$(codesign -dv "$APP" 2>&1 || true)
SIGN_ID=$(printf '%s\n' "$CS_INFO" | sed -n 's/^Identifier=//p' | head -1)
REQ=$(codesign -d -r- "$APP" 2>&1 | sed -n 's/^designated => //p' | head -1)

if [ "$PLIST_ID" != "$EXPECTED_BUNDLE" ] || [ "$SIGN_ID" != "$EXPECTED_BUNDLE" ]; then
    echo "❌ Bundle ID 不一致：Info.plist=${PLIST_ID} · codesign=${SIGN_ID} · 期望=${EXPECTED_BUNDLE}"
    echo "   TCC 授权会显示已勾选但实际不生效（旧记录按另一个标识锚定）"
    FAIL=1
fi
if [[ "$REQ" != *"identifier \"$EXPECTED_BUNDLE\""* ]]; then
    echo "❌ 签名 designated requirement 不含正确的 bundle ID：$REQ"
    FAIL=1
fi
if ! codesign --verify --deep --strict "$APP" >/dev/null 2>&1; then
    echo "❌ 代码签名校验失败（codesign --verify --deep --strict）"
    FAIL=1
fi

# 本机 dev 身份存在时，强制要求 app 的证书叶子哈希与它一致。
# 换了证书或退化成 ad-hoc 后，旧 TCC 记录会显示“已授权”但 SecCode 校验不匹配。
KEYCHAIN="$HOME/Library/Keychains/clawrdp-dev.keychain-db"
if [ -f "$KEYCHAIN" ]; then
    DEV_LEAF=$(security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null \
        | awk '/"ClawRDP Dev"/{print tolower($2); exit}')
    if [ -n "$DEV_LEAF" ] && [[ "$REQ" != *"certificate leaf = H\"$DEV_LEAF\""* ]]; then
        echo "❌ 签名证书与当前 ClawRDP Dev 身份不一致（会造成“授权了但没权限”）"
        echo "   app:      $REQ"
        echo "   keychain: certificate leaf = H\"$DEV_LEAF\""
        echo "   修复：确认 /Applications/ClawRDP.app 来自当前签名构建（build/app），重新部署；不要更换/删除证书"
        FAIL=1
    fi
fi
if [ "$FAIL" = 1 ]; then
    exit 1
fi
echo "✅ 标识一致：${EXPECTED_BUNDLE}（Info.plist = codesign = designated requirement）"

# ---------- 2. 真实会话：屏幕录制 + 辅助功能 ----------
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

if echo "$NEW_ENTRIES" | grep -q "preflight=false"; then
    echo "❌ 屏幕录制授权失效（远程看到的是测试图案）"
    FAIL=1
fi
if grep -q "Accessibility not granted" "$CAP"; then
    echo "❌ 辅助功能授权失效（远程无法操作键盘鼠标）"
    FAIL=1
elif ! grep -q "Accessibility granted; input pipeline active" "$CAP"; then
    echo "❌ 未确认辅助功能生效（会话日志缺少 'Accessibility granted; input pipeline active'）"
    FAIL=1
fi
if [ "$FAIL" = 1 ]; then
    echo "   修复：Mac 菜单栏 ClawRDP 图标 → Setup Guide → 对应步骤点按钮 → 系统设置打开 ClawRDP 开关 → 退出并重开"
    exit 1
fi
if ! echo "$PROBE_OUT" | grep -q "PASS"; then
    echo "❌ 视频管线异常（probe 未通过）"
    echo "$PROBE_OUT" | head -2
    exit 1
fi
echo "✅ 屏幕录制授权有效（采集正常，真实桌面帧已验证）"
echo "✅ 辅助功能授权有效（AXIsProcessTrusted = true，输入管线已启动）"
exit 0
