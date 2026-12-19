#!/usr/bin/env python3
"""列出全部运行中隧道（含 npc 配置生成的 NoStore 任务）"""
import json
import urllib.request
import http.cookiejar
import time
import sys

BASE = "http://127.0.0.1:8090"
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

r = json.load(op.open(urllib.request.Request(
    BASE + "/login/verify",
    data=b"username=admin&password=123",
    headers={"Content-Type": "application/x-www-form-urlencoded"})))
assert r["status"] == 1, r
time.sleep(6)

r = json.load(op.open(BASE + "/index/gettunnel?offset=0&limit=100&search="))
for t in r["rows"]:
    print("task %s port %s remark %s mode %s" % (t["Id"], t["Port"], t.get("Remark"), t.get("Mode")))

# 触发流量后再查
for i in range(5):
    try:
        urllib.request.urlopen("http://127.0.0.1:18000/", timeout=5)
    except Exception:
        pass
time.sleep(2)

r = json.load(op.open(BASE + "/flowstat/weekly"))
print("weekly all:", json.dumps(r["data"]["total"]))
