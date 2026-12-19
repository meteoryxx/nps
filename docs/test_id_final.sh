#!/bin/bash
# 重启后验证隧道 ID 稳定性
export XDG_RUNTIME_DIR=/run/user/$(id -u)
systemctl --user restart nps.service
sleep 8
curl -s -X POST http://127.0.0.1:8090/login/verify -c /tmp/idf.txt -d "username=admin&password=123" > /dev/null
sleep 6
curl -s -b /tmp/idf.txt "http://127.0.0.1:8090/index/gettunnel?offset=0&limit=100&search=&client_id=36" -o /tmp/idf.json
python3 - <<'PYEOF'
import json
d = json.load(open("/tmp/idf.json"))
ids = [(t["Id"], t["Port"], t.get("Remark")) for t in d["rows"]]
print("重启后隧道ID:", ids)
# 上次为 (5, 18000)，若 ID 稳定应仍为 5
if ids and ids[0][0] == 5:
    print("PASS: 隧道 ID 跨重启稳定（ID 持久化生效）")
else:
    print("NOTE: ID 发生变化")
PYEOF
