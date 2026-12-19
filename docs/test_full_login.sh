#!/bin/bash
# 登录功能全量测试：明文兼容 / RSA加密 / 防重放 / no-store / 错误密码
# 注意：请求间隔 >6s 避开 5s 频率保护
BASE="http://127.0.0.1:8090"
PASS=0; FAIL=0

check() {  # check <名称> <实际> <期望子串>
    if echo "$2" | grep -q "$3"; then
        echo "PASS: $1"
        PASS=$((PASS+1))
    else
        echo "FAIL: $1 -> got: $(echo "$2" | tr -d '\n' | head -c 120)"
        FAIL=$((FAIL+1))
    fi
    sleep 6
}

echo "=== 1. 登录页 no-store 头 ==="
H=$(curl -s -D - -o /dev/null "$BASE/login/meteor")
check "Cache-Control no-store" "$H" "no-store"

echo "=== 2. 明文登录兼容 ==="
R=$(curl -s -X POST "$BASE/login/verify" -d "username=admin&password=123")
check "明文登录成功" "$R" "login success"

echo "=== 3. 错误密码被拒 ==="
R=$(curl -s -X POST "$BASE/login/verify" -d "username=admin&password=wrongpw")
check "错误密码拒绝" "$R" "username or password incorrect"

echo "=== 4. RSA 加密登录 ==="
RSA_OUT=$(python3 "/mnt/d/工作文件夹/开发/nps/nps/docs/test_rsa_login.py" 2>&1)
check "RSA 加密登录成功" "$RSA_OUT" "login success"
sleep 6
echo "=== 5. RSA 重放被拒 ==="
check "重放拒绝(session expired)" "$RSA_OUT" "login session expired"

echo "=== 6. 错误密码 RSA 加密提交仍被拒 ==="
R=$(curl -s -c /tmp/t_ck.txt "$BASE/login/meteor" -o /dev/null; \
    NONCE=$(grep -oP 'login_nonce": "\K[a-z0-9]+' /tmp/t_ck.txt 2>/dev/null || echo ""); \
    curl -s -b /tmp/t_ck.txt -X POST "$BASE/login/verify" --data-urlencode "username=admin" --data-urlencode "password=NOT_A_VALID_RSA_BLOB")
check "非法负载按明文处理(拒绝)" "$R" "username or password incorrect"

echo ""
echo "RESULT: PASS=$PASS FAIL=$FAIL"
