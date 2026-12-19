#!/bin/bash
# 管理界面功能测试
BASE="http://127.0.0.1:8090"
CK=/tmp/ui_ck.txt
PASS=0; FAIL=0
check() {
    if [ "$2" = "$3" ]; then echo "PASS: $1"; PASS=$((PASS+1));
    else echo "FAIL: $1 (got: $2, want: $3)"; FAIL=$((FAIL+1)); fi
}

curl -s -X POST "$BASE/login/verify" -c "$CK" -d "username=admin&password=123" > /dev/null
sleep 6

# ping API
R=$(curl -s -b "$CK" "$BASE/client/pingclient?id=36")
echo "$R" | grep -q '"code": *1' && R1=ok || R1=$R
check "ping在线客户端" "$R1" "ok"

R=$(curl -s -b "$CK" "$BASE/client/pingclient?id=999")
echo "$R" | grep -q '"code": *0' && R2=ok || R2=$R
check "ping不存在客户端被拒" "$R2" "ok"

# 主题资源
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/static/js/nps-theme.js")
check "nps-theme.js" "$C" "200"
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/static/css/nps-darkmode.css")
check "nps-darkmode.css" "$C" "200"

# 布局标记
N=$(curl -s -b "$CK" "$BASE/index/index" | grep -c "npsThemeToggle")
check "布局含主题切换按钮" "$N" "1"
N=$(curl -s -b "$CK" "$BASE/index/index" | grep -c "npsDeviceTrigger")
check "布局含设备信息入口" "$N" "2"
N=$(curl -s -b "$CK" "$BASE/client/list" | grep -c "pingClient")
check "客户端列表含心跳检测" "$N" "2"

# no-store 头
H=$(curl -s -D - -o /dev/null "$BASE/login/meteor")
echo "$H" | grep -qi "no-store" && check "登录页no-store" ok ok || check "登录页no-store" miss ok

echo "RESULT: PASS=$PASS FAIL=$FAIL"
