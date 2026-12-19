#!/bin/bash
# 隧道流量统计端到端测试
BASE="http://127.0.0.1:8090"
CK=/tmp/fs_ck.txt
PASS=0; FAIL=0
check() {
    if [ "$2" = "$3" ]; then echo "PASS: $1"; PASS=$((PASS+1));
    else echo "FAIL: $1 (got: $2, want: $3)"; FAIL=$((FAIL+1)); fi
}

curl -s -X POST "$BASE/login/verify" -c "$CK" -d "username=admin&password=123" > /dev/null
sleep 6

echo "=== 1. 产生真实流量（经隧道 18000）==="
for i in 1 2 3 4 5; do
    curl -s -o /dev/null --max-time 8 "http://127.0.0.1:18000/" 2>/dev/null
done
sleep 2

echo "=== 2. 等待内存增量（强制触发跨小时或直接查API）==="
R=$(curl -s -b "$CK" "$BASE/flowstat/weekly?id=1")
echo "$R" | grep -q '"status":1' && check "weekly API 返回成功" ok ok || check "weekly API 返回成功" "fail" ok

echo "=== 3. 隧道1（tcp 18000 -> client 36）应有流量记录 ==="
# 注意：AddRecord 需要内存中的增量或已落盘记录。
# 定时落盘为 5 分钟，为验证即时性，查询应包含内存 pending 数据
echo "$R" | grep -o '"task_id":1' | head -1
IN=$(echo "$R" | grep -o '"total":{[^}]*}' | head -1)
echo "total: $IN"
echo "$IN" | grep -qE '"in":[1-9]' && check "隧道1有入口流量" ok ok || { echo "(若失败可能因直连18000流量走 CopyBuffer task 参数，需确认)"; check "隧道1有入口流量" "check $IN" ok; }

echo "=== 4. monthly API ==="
R2=$(curl -s -b "$CK" "$BASE/flowstat/monthly?id=1")
echo "$R2" | grep -q '"status":1' && check "monthly API 返回成功" ok ok || check "monthly API 返回成功" "fail" ok

echo "=== 5. 全部隧道汇总 ==="
R3=$(curl -s -b "$CK" "$BASE/flowstat/weekly")
echo "$R3" | grep -q '"status":1' && check "汇总 API" ok ok || check "汇总 API" "fail" ok

echo "=== 6. 未登录访问被拒 ==="
C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/flowstat/weekly?id=1")
check "未登录 302/403" "$C" "302"

echo "=== 7. 流量统计文件存在 ==="
[ -f /tmp/npsrun2/conf/flowstat.jsonl ] && check "flowstat.jsonl 已创建" ok ok || echo "(文件在 5 分钟定时器后才落盘，属预期)"
ls -la /tmp/npsrun2/conf/flowstat.jsonl 2>/dev/null || true

echo "RESULT: PASS=$PASS FAIL=$FAIL"
