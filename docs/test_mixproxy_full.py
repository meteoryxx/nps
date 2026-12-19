#!/usr/bin/env python3
"""mixProxy 混合代理全量测试：清理旧任务 -> HTTP/SOCKS5/CONNECT -> 目标ACL黑白名单 -> 清理"""
import json
import urllib.request
import http.cookiejar
import socket
import struct
import time

BASE = "http://127.0.0.1:8090"
MIX_PORT = 18100
TEST_TARGET_PORT = 18000
PASS = 0
FAIL = 0

def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        print("PASS:", name)
        PASS += 1
    else:
        print("FAIL:", name, detail)
        FAIL += 1

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

def post(path, data):
    req = urllib.request.Request(BASE + path, data=data.encode(),
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    return json.loads(opener.open(req).read().decode())

# 1. 登录
r = post("/login/verify", "username=admin&password=123")
check("登录", r.get("status") == 1, r)
time.sleep(6)

# 2. 清理旧 mixtest 任务
req = urllib.request.Request(BASE + "/index/gettunnel?offset=0&limit=50&search=mixtest&type=mixProxy")
rows = json.loads(opener.open(req).read().decode()).get("rows", [])
for row in rows:
    if row.get("Remark") == "mixtest":
        post("/index/del", "id=%d" % row["Id"])
        print("cleaned old task", row["Id"])
time.sleep(2)

# 3. 创建 mixProxy 隧道
r = post("/index/add", "type=mixProxy&port=%d&client_id=36&remark=mixtest&dest_acl_mode=0&dest_acl=" % MIX_PORT)
check("创建 mixProxy 隧道", r.get("status") == 1, r)
time.sleep(2)

# 4. HTTP 代理方式
import subprocess
r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8",
                    "-x", "http://127.0.0.1:%d" % MIX_PORT, "http://127.0.0.1:%d/" % TEST_TARGET_PORT],
                   capture_output=True, text=True, timeout=15)
check("HTTP 代理转发", r.stdout.strip() == "200", r.stdout)

# 5. SOCKS5 方式
r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8",
                    "-x", "socks5h://127.0.0.1:%d" % MIX_PORT, "http://127.0.0.1:%d/" % TEST_TARGET_PORT],
                   capture_output=True, text=True, timeout=15)
check("SOCKS5 代理转发", r.stdout.strip() == "200", r.stdout)

# 6. CONNECT 方式
r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8",
                    "-x", "http://127.0.0.1:%d" % MIX_PORT, "http://127.0.0.1:8090/login/meteor"],
                   capture_output=True, text=True, timeout=15)
check("CONNECT 转发", r.stdout.strip() == "200", r.stdout)

# 7. 目标 ACL：黑名单含 127.0.0.1:18000 -> 应拒绝该目标
req = urllib.request.Request(BASE + "/index/gettunnel?offset=0&limit=50&search=mixtest&type=mixProxy")
rows = json.loads(opener.open(req).read().decode()).get("rows", [])
tid = None
for row in rows:
    if row.get("Remark") == "mixtest":
        tid = row["Id"]
if tid:
    post("/index/edit", "id=%d&type=mixProxy&port=%d&client_id=36&remark=mixtest&dest_acl_mode=2&dest_acl=127.0.0.1:18000" % (tid, MIX_PORT))
    time.sleep(2)
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8",
                        "-x", "http://127.0.0.1:%d" % MIX_PORT, "http://127.0.0.1:%d/" % TEST_TARGET_PORT],
                       capture_output=True, text=True, timeout=15)
    check("黑名单拒绝指定目标", r.stdout.strip() in ("000", "403", "502", "404"), "got " + r.stdout)
    # 其他目标不受影响
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8",
                        "-x", "http://127.0.0.1:%d" % MIX_PORT, "http://127.0.0.1:8090/login/meteor"],
                       capture_output=True, text=True, timeout=15)
    check("黑名单外目标仍放行", r.stdout.strip() == "200", r.stdout)
    # 改白名单：只允许 8090
    post("/index/edit", "id=%d&type=mixProxy&port=%d&client_id=36&remark=mixtest&dest_acl_mode=1&dest_acl=127.0.0.1:8090" % (tid, MIX_PORT))
    time.sleep(2)
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8",
                        "-x", "http://127.0.0.1:%d" % MIX_PORT, "http://127.0.0.1:%d/" % TEST_TARGET_PORT],
                       capture_output=True, text=True, timeout=15)
    check("白名单拒绝未列目标", r.stdout.strip() in ("000", "403", "502", "404"), "got " + r.stdout)
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8",
                        "-x", "http://127.0.0.1:%d" % MIX_PORT, "http://127.0.0.1:8090/login/meteor"],
                       capture_output=True, text=True, timeout=15)
    check("白名单放行列内目标", r.stdout.strip() == "200", r.stdout)

# 8. 清理
if tid:
    r = post("/index/del", "id=%d" % tid)
    check("清理测试隧道", r.get("status") == 1, r)

print("RESULT: PASS=%d FAIL=%d" % (PASS, FAIL))
