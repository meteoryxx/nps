#!/bin/bash
# MAC 白名单拒绝路径测试（最终修正版）
#
# 关键：clients.json 的多条记录分隔符是 "\n*#*"（换行 + *#*），
# 由 loadSyncMapFromFile 用 strings.Split(b, "\n"+CONN_DATA_SEQ) 切分。
# 用错分隔符会导致服务端加载不到客户端，进而把文件写空。
set -u
SRV_CONF=/tmp/npsrun2/conf/nps.conf
NPC_CONF=/tmp/npcrun2/conf/npc.conf
SRV_LOG=/tmp/npsrun2/server.log
NPC_LOG=/tmp/npcrun2/npc.log
REAL_MAC="00:15:5d:0a:bb:9e"
BAD_MAC="ff:ff:ff:ff:ff:ff"

pass=0; fail=0

stop_all() {
  systemctl --user stop nps.service npc.service 2>/dev/null
  pkill -9 -x nps3 2>/dev/null; pkill -9 -x npc2 2>/dev/null
  sleep 2
}

write_lists() { # $1=客户端级MAC(可空) $2=全局MAC(可空)
python3 - "$1" "$2" << 'PY'
import json,sys
cm,gm=sys.argv[1],sys.argv[2]
SEP='\n*#*'
cp='/tmp/npsrun2/conf/clients.json'
raw=open(cp,encoding='utf-8').read()
chunks=[c for c in raw.split(SEP) if c.strip()]
out=[];found=False
for c in chunks:
    d=json.loads(c)
    if d.get('Id')==36:
        found=True
        d['MacList']=[{"value":cm,"remark":""}] if cm else []
    out.append(json.dumps(d,ensure_ascii=False,separators=(',',':')))
assert found, "未找到 Id=36，chunks=%d" % len(chunks)
# 服务端 storeSyncMapToFile 会在末尾追加 "\n*#*"，这里保持同样格式
open(cp,'w',encoding='utf-8').write(SEP.join(out)+SEP)
gp='/tmp/npsrun2/conf/global.json'
g=json.load(open(gp,encoding='utf-8'))
g['mac_list']=[{"value":gm,"remark":""}] if gm else []
json.dump(g,open(gp,'w',encoding='utf-8'),ensure_ascii=False,indent=2)
PY
}

set_switch() { sed -i "s/^mac_white_list_enable=.*/mac_white_list_enable=$1/" "$SRV_CONF"; }
start_srv() { systemctl --user start nps.service; sleep 7; }
start_npc() { systemctl --user start npc.service; sleep 8; }

verify() {
  local name="$1" expect="$2" code ok verdict
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 http://127.0.0.1:18000/ 2>/dev/null)
  ok=0; { [ "$code" = "404" ] || [ "$code" = "200" ]; } && ok=1
  if [ "$expect" = "ok" ]; then
    { [ "$ok" = "1" ] && verdict="PASS" && pass=$((pass+1)) || { verdict="FAIL"; fail=$((fail+1)); }; }
  else
    { [ "$ok" = "0" ] && verdict="PASS" && pass=$((pass+1)) || { verdict="FAIL"; fail=$((fail+1)); }; }
  fi
  echo "[$verdict] $name  (http=$code)"
  if [ "$verdict" = "FAIL" ]; then
    echo "    服务端:"; tail -4 "$SRV_LOG" | sed 's/^/      /'
    echo "    客户端:"; tail -4 "$NPC_LOG" | sed 's/^/      /'
  fi
}

run_case() {
  echo "=== $1 ==="
  stop_all
  write_lists "$2" "$3"
  set_switch "$4"
  start_srv; start_npc
  verify "$1" "$5"
}

run_case "T1 客户端级白名单不匹配 → 拒绝"        "$BAD_MAC" ""          true  blocked
run_case "T2 全局白名单不匹配 → 拒绝"            ""        "$BAD_MAC"   true  blocked
run_case "T3 客户端级白名单匹配 → 放行"          "$REAL_MAC" ""         true  ok
run_case "T4 全局白名单匹配 → 放行"              ""        "$REAL_MAC"  true  ok
run_case "T5 客户端级不匹配+全局匹配 → 放行(或)"  "$BAD_MAC" "$REAL_MAC" true  ok
run_case "T6 开关关闭+白名单不匹配 → 放行"       "$BAD_MAC" "$BAD_MAC"  false ok

echo
echo "=== 还原环境 ==="
stop_all
write_lists "$REAL_MAC" ""
set_switch false
start_srv; start_npc
echo
echo "================= 汇总 ================="
echo "PASS=$pass  FAIL=$fail"
