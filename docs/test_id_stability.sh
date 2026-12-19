#!/bin/bash
# 验证 NoStore 隧道 ID 跨重启稳定性
export XDG_RUNTIME_DIR=/run/user/$(id -u)
systemctl --user restart nps.service
sleep 300
echo "=== 5分钟后 global.json ID 水位 ==="
python3 - <<PYEOF
import json
g = json.load(open("/tmp/npsrun2/conf/global.json"))
print({k: v for k, v in g.items() if "increase" in k})
PYEOF
curl -s -X POST http://127.0.0.1:8090/login/verify -c /tmp/id2.txt -d "username=admin&password=123" > /dev/null
sleep 6
curl -s -b /tmp/id2.txt "http://127.0.0.1:8090/index/gettunnel?offset=0&limit=100&search=&client_id=36" -o /tmp/id3.json
python3 - <<PYEOF
import json
d = json.load(open("/tmp/id3.json"))
print("重启后隧道ID:", [(t["Id"], t["Port"]) for t in d["rows"]])
PYEOF
