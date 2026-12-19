#!/bin/bash
# WebSocket 桥接端到端测试：npc 切换到 ws 传输验证后恢复
set -x
# 1. 服务端开启 ws_bridge_port
grep -q '^ws_bridge_port=' /tmp/npsrun2/conf/nps.conf && sed -i 's/^ws_bridge_port=.*/ws_bridge_port=8026/' /tmp/npsrun2/conf/nps.conf || echo 'ws_bridge_port=8026' >> /tmp/npsrun2/conf/nps.conf
export XDG_RUNTIME_DIR=/run/user/$(id -u)
systemctl --user restart nps.service
sleep 6

# 备份 npc 配置
cp /tmp/npcrun2/conf/npc.conf /tmp/npc.conf.bak

# 2. npc 切换到 ws
sed -i 's/^conn_type=.*/conn_type=ws/; s/^server_addr=.*/server_addr=127.0.0.1:8026/' /tmp/npcrun2/conf/npc.conf
systemctl --user restart npc.service
sleep 8

# 3. 验证：npc 日志与服务端隧道
echo "=== npc log tail ==="
tail -8 /tmp/npcrun2/npc.log
echo "=== server tunnel check ==="
curl -s -o /dev/null -w "tunnel via ws bridge: %{http_code}\n" --max-time 8 http://127.0.0.1:18000/
echo "=== server log (ws related) ==="
grep -a "websocket\|clientId 36 connection" /tmp/npsrun2/server.log | tail -5

# 4. 恢复 tcp 配置
cp /tmp/npc.conf.bak /tmp/npcrun2/conf/npc.conf
systemctl --user restart npc.service
sleep 6
curl -s -o /dev/null -w "tunnel restored tcp: %{http_code}\n" --max-time 8 http://127.0.0.1:18000/
