#!/usr/bin/env python3
"""混合代理(mixProxy)功能端到端验证：同一端口同时跑 HTTP 代理与 SOCKS5 代理"""
import json
import urllib.request
import http.cookiejar
import socket
import base64
import struct

BASE = "http://127.0.0.1:8090"
MIX_PORT = 18100  # mixProxy 隧道端口
TEST_TARGET_PORT = 18000  # 已有 tcp 隧道 -> 客户端 127.0.0.1:8080（WSL 内 npc 侧）

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

# 1. 登录
data = b"username=admin&password=123"
req = urllib.request.Request(BASE + "/login/verify", data=data,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
resp = opener.open(req)
r = json.loads(resp.read().decode())
assert r["status"] == 1, "login failed: %s" % r

# 2. 创建 mixProxy 隧道（client 36 为现有测试客户端）
data = ("type=mixProxy&port=%d&client_id=36&remark=mixtest&dest_acl_mode=0&dest_acl=" % MIX_PORT).encode()
req = urllib.request.Request(BASE + "/index/add", data=data,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
resp = opener.open(req)
r = json.loads(resp.read().decode())
print("add mixProxy tunnel:", r)
assert r["status"] == 1

import time
time.sleep(2)

# 3. 测试 HTTP 代理方式（绝对 URI GET）
# 目标：通过 mix 端口访问 127.0.0.1:18000（tcp 隧道->npc 本地 8080）
proxy_req = urllib.request.Request("http://127.0.0.1:%d/" % TEST_TARGET_PORT)
proxy_req.set_proxy("127.0.0.1:%d" % MIX_PORT, "http")
try:
    resp = urllib.request.urlopen(proxy_req, timeout=10)
    print("HTTP-proxy GET status:", resp.status, "len:", len(resp.read()))
    assert resp.status == 200
    print("[PASS] HTTP proxy via mix port")
except Exception as e:
    print("[FAIL] HTTP proxy:", e)
    raise

# 4. 测试 SOCKS5 方式（CONNECT 等价：socks5 connect 到 127.0.0.1:18000）
def socks5_connect(proxy_host, proxy_port, dst_host, dst_port):
    s = socket.create_connection((proxy_host, proxy_port), timeout=10)
    s.sendall(b"\x05\x01\x00")  # 无认证
    resp = s.recv(2)
    assert resp[0] == 5 and resp[1] == 0, "socks5 greeting failed: %r" % resp
    # CONNECT
    host_bytes = dst_host.encode()
    req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack(">H", dst_port)
    s.sendall(req)
    resp = s.recv(10)
    assert resp[1] == 0, "socks5 connect failed: %r" % resp
    return s

try:
    s = socks5_connect("127.0.0.1", MIX_PORT, "127.0.0.1", TEST_TARGET_PORT)
    s.sendall(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
    data = s.recv(4096)
    assert data.startswith(b"HTTP/1.1 200") or b"HTTP/1." in data, "no http response via socks5: %r" % data[:50]
    print("[PASS] SOCKS5 via mix port, response:", data.split(b"\r\n")[0])
    s.close()
except Exception as e:
    print("[FAIL] SOCKS5:", e)
    raise

# 5. 清理：删除测试隧道
req = urllib.request.Request(BASE + "/index/gettunnel?search=1")
# 找到 id：直接从 list 接口查
req = urllib.request.Request(BASE + "/index/list?id=0&search=&type=mixProxy")
try:
    resp = opener.open(req)
    # 该接口返回 bootstrap-table 格式
    rows = json.loads(resp.read().decode()).get("rows", [])
    for row in rows:
        if row.get("Remark") == "mixtest":
            tid = row["Id"]
            req = urllib.request.Request(BASE + "/index/del", data=("id=%d" % tid).encode(),
                                         headers={"Content-Type": "application/x-www-form-urlencoded"})
            resp = opener.open(req)
            print("cleanup tunnel:", json.loads(resp.read().decode()))
except Exception as e:
    print("cleanup skipped:", e)

print("mixProxy ALL TESTS DONE")
