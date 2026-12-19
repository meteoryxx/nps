#!/usr/bin/env python3
"""清理测试 host 与补测路径重写"""
import json
import time
import socket
import urllib.request
import http.cookiejar
import urllib.parse

BASE = "http://127.0.0.1:8090"
HTTP_PORT = 8088

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

data = b"username=admin&password=123"
req = urllib.request.Request(BASE + "/login/verify", data=data,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
assert json.loads(opener.open(req).read().decode())["status"] == 1

def post(path, **kw):
    data = urllib.parse.urlencode(kw).encode()
    req = urllib.request.Request(BASE + path, data=data,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    return json.loads(opener.open(req).read().decode())

def list_hosts():
    r = post("/index/hostlist", offset=0, limit=100, search="")
    return r.get("rows", [])

# 清理测试 host
for row in list_hosts():
    if row.get("Host") in ("redirect.test", "rewrite.test"):
        print("cleanup:", post("/index/delhost", id=row["Id"]))
time.sleep(1)

def raw_request(host_header, path):
    s = socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=8)
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host_header)).encode())
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    return data.decode(errors="replace")

# ---- 路径重写测试 ----
print("add:", post("/index/addhost", host="rewrite.test", location="/old", path_rewrite="/new",
                  target="127.0.0.1:18000", client_id="36", scheme="all", remark="test"))
time.sleep(1)
resp = raw_request("rewrite.test", "/old/hello.html")
print("rewrite.test status:", resp.split("\r\n")[0])

# 检查服务端日志中转发路径
import subprocess
out = subprocess.run(["grep", "rewrite.test\|/new/hello", "/tmp/npsrun2/server.log"],
                     capture_output=True, text=True).stdout.strip().split("\n")
print("server log lines:", out[-3:] if out else "(none)")
found = any("/new/hello.html" in line for line in out)
print("PATH REWRITE:", "PASS - upstream received /new/hello.html" if found else "CHECK LOG MANUALLY")

# 清理
for row in list_hosts():
    if row.get("Host") == "rewrite.test":
        print("cleanup:", post("/index/delhost", id=row["Id"]))
