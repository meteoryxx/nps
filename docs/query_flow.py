#!/usr/bin/env python3
"""按隧道查询流量周报"""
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

tid = sys.argv[1] if len(sys.argv) > 1 else ""
url = BASE + "/flowstat/weekly" + ("?id=" + tid if tid else "")
r = json.load(op.open(url))
d = r["data"]
print("task_id:", d["task_id"])
print("total:", json.dumps(d["total"]))
print("points:", len(d["points"]))
for p in d["points"][:5]:
    print("  bucket %s in=%s out=%s" % (time.strftime("%m-%d %H:00", time.gmtime(p["h"])), p["in"], p["out"]))

import os
f = "/tmp/npsrun2/conf/flowstat.jsonl"
print("flowstat.jsonl:", "exists %d bytes" % os.path.getsize(f) if os.path.exists(f) else "not yet flushed (expected, 5min flusher)")
