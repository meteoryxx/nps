#!/bin/bash
# 登录入口配置测试：默认 meteor -> 自定义入口 -> 恢复
BASE="http://127.0.0.1:8090"
CONF=/tmp/npsrun2/conf/nps.conf
PASS=0; FAIL=0
check() {
    if [ "$2" = "$3" ]; then echo "PASS: $1"; PASS=$((PASS+1));
    else echo "FAIL: $1 (got: $2, want: $3)"; FAIL=$((FAIL+1)); fi
}
SVC() { export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user restart nps.service; sleep 8; }

# 1. 默认入口
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/login/meteor")
check "默认入口 /login/meteor 200" "$C" "200"
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/login/custom99")
check "默认时自定义入口 404" "$C" "404"
R=$(curl -s -o /dev/null -w "%{redirect_url}" "$BASE/index/index")
echo "$R" | grep -q "/login/meteor" && check "未登录重定向跟随默认入口" ok ok || check "未登录重定向跟随默认入口" "$R" meteor

# 2. 切换自定义入口
sed -i "s/^web_login_entry=.*/web_login_entry=custom99/" "$CONF"
SVC
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/login/custom99")
check "自定义入口 200" "$C" "200"
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/login/meteor")
check "旧入口 404" "$C" "404"
R=$(curl -s -o /dev/null -w "%{redirect_url}" "$BASE/index/index")
echo "$R" | grep -q "/login/custom99" && check "重定向跟随自定义入口" ok ok || check "重定向跟随自定义入口" "$R" custom99
R=$(curl -s -o /dev/null -w "%{redirect_url}" "$BASE/login/out")
echo "$R" | grep -q "/login/custom99" && check "退出登录跟随自定义入口" ok ok || check "退出登录跟随自定义入口" "$R" custom99

# 3. 自定义入口正常登录
R=$(curl -s -X POST "$BASE/login/verify" -c /tmp/le_ck.txt -d "username=admin&password=123")
echo "$R" | grep -q "login success" && check "自定义入口登录成功" ok ok || check "自定义入口登录成功" "$R" ok

# 4. 非法关键字回退
sed -i "s/^web_login_entry=.*/web_login_entry=..\/evil/" "$CONF"
SVC
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/login/meteor")
check "非法关键字回退默认 meteor" "$C" "200"
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/login/..%2Fevil")
check "路径穿越入口不存在" "$C" "404"

# 5. 恢复默认
sed -i "s/^web_login_entry=.*/web_login_entry=meteor/" "$CONF"
SVC
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/login/meteor")
check "恢复默认 meteor" "$C" "200"

echo "RESULT: PASS=$PASS FAIL=$FAIL"
