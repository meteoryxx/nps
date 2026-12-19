#!/bin/bash
# 新旧客户端双向兼容性矩阵测试（修正版）
#
# 修正点：
#  - systemd 实际执行的路径是 /tmp/nps3 与 /tmp/npc2，部署必须覆盖这两个路径
#  - global.json 的 mac_list 是 AccessList 格式：[{"value":"..","remark":".."}]
#  - clients.json 多条记录分隔符是 "\n*#*"，且末尾也带分隔符
#  - clients.json 的 VerifyKey 存明文 vkey（服务端自己做 md5）
set -u
SRV_CONF=/tmp/npsrun2/conf/nps.conf
NPC_CONF=/tmp/npcrun2/conf/npc.conf
SRV_LOG=/tmp/npsrun2/server.log
NPC_LOG=/tmp/npcrun2/npc.log
NEW_NPS=/tmp/npsrun2/nps3
OLD_NPS=/tmp/nps_old
NEW_NPC=/tmp/new_npc
OLD_NPC=/tmp/old_npc
OLD_RUN=/tmp/npsoldrun
REAL_MAC="00:15:5d:0a:bb:9e"
BAD_MAC="ff:ff:ff:ff:ff:ff"

pass=0; fail=0

# 等待服务端所有桥接端口就绪（WS/WSS 桥接是异步启动的）
wait_ports() {
  local need="$*"
  for i in $(seq 1 20); do
    local missing=""
    for p in $need; do
      ss -tln 2>/dev/null | grep -q ":$p " || missing="$missing $p"
    done
    [ -z "$missing" ] && return 0
    sleep 1
  done
  echo "    [warn] 端口未就绪:$missing"
}

stop_all() {
  systemctl --user stop nps.service npsold.service npc.service 2>/dev/null
  pkill -9 -x nps3 2>/dev/null; pkill -9 -x npc2 2>/dev/null
  pkill -9 -x nps_old 2>/dev/null
  sleep 2
}
# 启动服务端：$1=new|old
start_srv() {
  stop_all
  if [ "$1" = "old" ]; then
    systemctl --user start npsold.service
  else
    systemctl --user start nps.service
  fi
  sleep 3
  wait_ports 8024 8026 8027
  sleep 4
}
start_npc() { # $1=二进制
  systemctl --user stop npc.service 2>/dev/null; pkill -9 -x npc2 2>/dev/null; sleep 1
  cp -f "$1" /tmp/npc2 || { echo "    [dbg] CP FAILED"; return; }
  systemctl --user start npc.service
  sleep 8
}
# 停止客户端后修改配置（客户端启动时会把自己的配置写回文件，所以必须先停）
set_npc_transport() { # $1=conn_type $2=server_addr
  # 先停掉正在运行的客户端，否则它退出时可能把旧配置写回文件
  systemctl --user stop npc.service 2>/dev/null; pkill -9 -x npc2 2>/dev/null; sleep 2
  sed -i "s/^conn_type=.*/conn_type=$1/" "$NPC_CONF"
  sed -i "s/^server_addr=.*/server_addr=$2/" "$NPC_CONF"
  echo -n "    配置已改为: "
  grep -E '^(conn_type|server_addr)=' "$NPC_CONF" | tr '\n' ' '
  echo
}
set_mac_switch() {
  sed -i "s/^mac_white_list_enable=.*/mac_white_list_enable=$1/" "$SRV_CONF"
  sed -i "s/^mac_white_list_enable=.*/mac_white_list_enable=$1/" /tmp/npsoldrun/conf/nps.conf
}
reset_npc_conf() { sed -i 's/^conn_type=.*/conn_type=tcp/; s/^server_addr=.*/server_addr=127.0.0.1:8024/' "$NPC_CONF"; }

# 停服状态下改白名单：$1=客户端级MAC(可空) $2=全局MAC(可空)
set_lists() {
python3 - "$1" "$2" << 'PYEOF'
import json,sys
cm,gm=sys.argv[1],sys.argv[2]
SEP='\n*#*'
cp='/tmp/npsrun2/conf/clients.json'
raw=open(cp,encoding='utf-8').read()
out=[];found=False
for c in [x for x in raw.split(SEP) if x.strip()]:
    d=json.loads(c)
    if d.get('Id')==36:
        found=True
        d['MacList']=[{"value":cm,"remark":""}] if cm else []
    out.append(json.dumps(d,ensure_ascii=False,separators=(',',':')))
assert found, "未找到 Id=36"
open(cp,'w',encoding='utf-8').write(SEP.join(out)+SEP)
gp='/tmp/npsrun2/conf/global.json'
g=json.load(open(gp,encoding='utf-8'))
g['mac_list']=[{"value":gm,"remark":""}] if gm else []
# 必须保留本机免验证白名单，否则全局密码校验会拦住测试请求
g['white_ip_list']=[{"value":"127.0.0.1","remark":"本机免验证"}]
g['black_ip_list']=[]
json.dump(g,open(gp,'w',encoding='utf-8'),ensure_ascii=False,indent=2)
# 同步到旧服务端运行目录
import shutil
for f in ('clients.json','global.json'):
    shutil.copyfile('/tmp/npsrun2/conf/'+f, '/tmp/npsoldrun/conf/'+f)
PYEOF
}

verify() { # $1=用例名 $2=期望 ok|blocked
  local name="$1" expect="$2" code ok verdict
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 http://127.0.0.1:18000/ 2>/dev/null)
  ok=0; { [ "$code" = "404" ] || [ "$code" = "200" ]; } && ok=1
  if [ "$expect" = "ok" ]; then
    if [ "$ok" = "1" ]; then verdict="PASS"; pass=$((pass+1)); else verdict="FAIL"; fail=$((fail+1)); fi
  else
    if [ "$ok" = "0" ]; then verdict="PASS"; pass=$((pass+1)); else verdict="FAIL"; fail=$((fail+1)); fi
  fi
  echo "[$verdict] $name  (http=$code)"
  if [ "$verdict" = "FAIL" ]; then
    echo "    服务端:"; tail -4 "$SRV_LOG" | sed 's/^/      /'
    echo "    客户端:"; tail -4 "$NPC_LOG" | sed 's/^/      /'
  fi
}

echo "############################################################"
echo "# 场景A: 新版服务端 + MAC开关关闭"
echo "############################################################"
set_mac_switch false
set_lists "$REAL_MAC" ""
reset_npc_conf
start_srv new; start_npc "$NEW_NPC"
verify "A1 新服务端(开关关) + 新客户端" ok
reset_npc_conf; start_npc "$OLD_NPC"
verify "A2 新服务端(开关关) + 旧客户端" ok

echo
echo "############################################################"
echo "# 场景B: 新版服务端 + MAC开关开启（未配白名单=应放行）"
echo "############################################################"
set_mac_switch true
reset_npc_conf
start_srv new; start_npc "$NEW_NPC"
verify "B1 新服务端(开关开,无白名单) + 新客户端" ok
reset_npc_conf; start_npc "$OLD_NPC"
verify "B2 新服务端(开关开,无白名单) + 旧客户端" ok

echo
echo "############################################################"
echo "# 场景C: 旧版服务端 + 新客户端（关键：MAC帧不能被当成connType）"
echo "############################################################"
set_mac_switch false
reset_npc_conf
start_srv old; start_npc "$NEW_NPC"
verify "C1 旧服务端 + 新客户端" ok

echo
echo "############################################################"
echo "# 场景D: 旧版服务端 + 旧客户端（基线）"
echo "############################################################"
reset_npc_conf
start_srv old; start_npc "$OLD_NPC"
verify "D1 旧服务端 + 旧客户端" ok

echo
echo "############################################################"
echo "# 场景E: 新版服务端 + 开关开启 + 白名单不匹配"
echo "############################################################"
stop_all
set_mac_switch true
set_lists "$BAD_MAC" ""
start_srv new; start_npc "$NEW_NPC"
verify "E1 新客户端 + 白名单不匹配 → 拒绝" blocked
stop_all
set_lists "$REAL_MAC" ""
start_srv new; start_npc "$OLD_NPC"
verify "E2 旧客户端(不上报MAC) → 放行" ok

echo
echo "############################################################"
echo "# 场景F: 各传输协议在新版服务端+新客户端下的连通性"
echo "############################################################"
set_mac_switch false
stop_all; set_lists "$REAL_MAC" ""
reset_npc_conf
start_srv new
for combo in "tcp:127.0.0.1:8024" "ws:127.0.0.1:8026" "wss:127.0.0.1:8027"; do
  ct=${combo%%:*}; addr=${combo#*:}
  set_npc_transport "$ct" "$addr"
  start_npc "$NEW_NPC"
  verify "F 传输 $ct ($addr)" ok
done

echo
echo "############################################################"
echo "# 场景G: 各传输协议 + 旧客户端"
echo "############################################################"
start_srv new
# 旧客户端(0.26.22)只支持 tcp 与 kcp，没有 ws/wss 分支，
# 因此用 ws/wss 时旧客户端会落到 kcp 分支去连 WS 端口，必然失败——这是预期行为。
for combo in "tcp:127.0.0.1:8024"; do
  ct=${combo%%:*}; addr=${combo#*:}
  set_npc_transport "$ct" "$addr"
  start_npc "$OLD_NPC"
  verify "G 传输 $ct ($addr) + 旧客户端" ok
done
for combo in "ws:127.0.0.1:8026" "wss:127.0.0.1:8027"; do
  ct=${combo%%:*}; addr=${combo#*:}
  set_npc_transport "$ct" "$addr"
  start_npc "$OLD_NPC"
  verify "G 传输 $ct ($addr) + 旧客户端(不支持ws,预期失败)" blocked
done

echo
echo "=== 还原环境 ==="
set_mac_switch false
stop_all; set_lists "$REAL_MAC" ""
reset_npc_conf
start_srv new; start_npc "$NEW_NPC"
echo
echo "================= 汇总 ================="
echo "PASS=$pass  FAIL=$fail"
