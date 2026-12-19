#!/usr/bin/env python3
"""端到端核对：列表 API 的 flow_totals 与实际流量"""
import json
import urllib.request
import http.cookiejar
import time

BASE = "http://127.0.0.1:8090"
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
r = json.load(op.open(urllib.request.Request(
    BASE + "/login/verify",
    data=b"username=admin&password=123",
    headers={"Content-Type": "application/x-www-form-urlencoded"})))
assert r["status"] == 1
time.sleep(6)

# 产生一些流量
op.open("http://127.0.0.1:18000/small", timeout=8).read()
op.open("http://127.0.0.1:18000/small", timeout=8).read()
time.sleep(1)

d = json.load(op.open(BASE + "/index/gettunnel?offset=0&limit=50&search=&client_id=36"))
print("flow_totals:", d.get("flow_totals"))
print("当前隧道:", [(t["Id"], t["Port"], t.get("Remark")) for t in d["rows"]])

# 与 flowstat/weekly 交叉核对
w = json.load(op.open(BASE + "/flowstat/weekly"))["data"]
print("weekly all total:", w["total"])
for t in d["rows"]:
    tid = str(t["Id"])
    v = d.get("flow_totals", {}).get(tid)
    if v:
        print("task %s: 7天 in=%.1f MB out=%.1f MB" % (tid, v[0] / 1048576, v[1] / 1048576))
