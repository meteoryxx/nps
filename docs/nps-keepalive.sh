#!/bin/bash
# NPS WSL 守护脚本
# 用法: bash /tmp/npsrun2/keepalive.sh
# 作用: 定期检查 nps/npc 是否存活，挂了自动拉起

RUN_DIR=/tmp/npsrun2
NPC_DIR=/tmp/npcrun2
NPS_BIN=/tmp/nps3
NPC_BIN=/tmp/npc2

check_and_restart() {
    # 检查 nps
    if ! pgrep -f "$NPS_BIN" > /dev/null 2>&1; then
        echo "[$(date '+%F %T')] nps 已退出，正在重启..."
        cd "$RUN_DIR" && setsid "$NPS_BIN" -conf_path=. >> "$RUN_DIR/server.log" 2>&1 < /dev/null &
        sleep 3
    fi

    # 检查 npc
    if ! pgrep -f "$NPC_BIN" > /dev/null 2>&1; then
        echo "[$(date '+%F %T')] npc 已退出，正在重启..."
        cd "$NPC_DIR" && setsid "$NPC_BIN" -config="$NPC_DIR/conf/npc.conf" >> "$NPC_DIR/npc.log" 2>&1 < /dev/null &
        sleep 3
    fi
}

# 首次启动
check_and_restart

# 守护循环
while true; do
    sleep 15
    check_and_restart
done
