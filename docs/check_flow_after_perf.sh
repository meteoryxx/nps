#!/bin/bash
# 性能测试后的流量统计核对
CK=/tmp/pz.txt
curl -s -X POST http://127.0.0.1:8090/login/verify -c $CK -d "username=admin&password=123" > /dev/null
sleep 6
echo "=== 当前隧道列表 ==="
curl -s -b $CK "http://127.0.0.1:8090/index/gettunnel?offset=0&limit=100&search=&client_id=36" -o /tmp/tlz.json
python3 - <<'PYEOF'
import json
d = json.load(open("/tmp/tlz.json"))
for t in d["rows"]:
    print("  task %s port %s remark %s" % (t["Id"], t["Port"], t.get("Remark")))
PYEOF
echo "=== 全部隧道流量（weekly 汇总）==="
curl -s -b $CK "http://127.0.0.1:8090/flowstat/weekly" -o /tmp/flz.json
python3 - <<'PYEOF'
import json
d = json.load(open("/tmp/flz.json"))["data"]
tot = d["total"]
print("  all total: in=%.1f MB out=%.1f MB" % (tot["in"]/1048576, tot["out"]/1048576))
for p in d["points"]:
    print("  bucket %s: in=%.1f MB" % (p["h"], p["in"]/1048576))
PYEOF
echo "=== task 明细 ==="
for id in $(python3 -c "import json; print(' '.join(str(t['Id']) for t in json.load(open('/tmp/tlz.json'))['rows']))"); do
    curl -s -b $CK "http://127.0.0.1:8090/flowstat/weekly?id=$id" -o /tmp/fl_$id.json
    python3 - <<PYEOF
import json
d = json.load(open("/tmp/fl_$id.json"))["data"]
tot = d["total"]
print("  task $id: in=%.1f MB" % (tot["in"]/1048576))
PYEOF
done
