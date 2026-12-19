#!/usr/bin/env python3
"""验证隧道级目标 ACL：黑名单拒绝、白名单放行"""
import json
import socket
import struct
import urllib.request
import http.cookiejar

BASE = "http://127.0.0.1:8090"
MIX_PORT = 18100
TUNNEL_ID = 6  # mixtest 隧道

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

data = b"username=admin&password=123"
req = urllib.request.Request(BASE + "/login/verify", data=data,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
assert json.loads(opener.open(req).read().decode())["status"] == 1

def set_acl(mode, acl):
    data = ("id=%d&type=mixProxy&port=%d&client_id=36&remark=mixtest&dest_acl_mode=%d&dest_acl=%s"
            % (TUNNEL_ID, MIX_PORT, mode, urllib.parse.quote(acl))).encode()
    req = urllib.request.Request(BASE + "/index/edit", data=data,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    r = json.loads(opener.open(req).read().decode())
    print("set acl mode=%d: %s" % (mode, r))
    assert r["status"] == 1
    import time; time.sleep(2)

import urllib.parse

def socks5_try(dst, port):
    """返回 SOCKS5 CONNECT 应答码"""
    try:
        s = socket.create_connection(("127.0.0.1", MIX_PORT), timeout=8)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2)[1] == 0
        req = b"\x05\x01\x00\x03" + bytes([len(dst)]) + dst.encode() + struct.pack(">H", port)
        s.sendall(req)
        reply = s.recv(10)
        s.close()
        return reply[1] if len(reply) > 1 else -1
    except Exception as e:
        return "ERR:%s" % e

# 黑名单测试：拒绝 *.badsite.com
set_acl(2, "*.badsite.com")
r1 = socks5_try("www.badsite.com", 80)
r2 = socks5_try("127.0.0.1", 18000)
print("blacklist deny www.badsite.com -> reply code:", r1, "(2=notAllowed expected)")
print("blacklist allow 127.0.0.1 -> reply code:", r2, "(0=succeeded expected)")

# 白名单测试：仅允许 127.0.0.1
set_acl(1, "127.0.0.1")
r3 = socks5_try("www.badsite.com", 80)
r4 = socks5_try("127.0.0.1", 18000)
print("whitelist deny  www.badsite.com -> reply code:", r3, "(2=notAllowed expected)")
print("whitelist allow 127.0.0.1 -> reply code:", r4, "(0=succeeded expected)")

# 关闭 ACL
set_acl(0, "")

ok = (r1 == 2 and r2 == 0 and r3 == 2 and r4 == 0)
print("ACL RESULT:", "PASS" if ok else "FAIL")

# 清理测试隧道
req = urllib.request.Request(BASE + "/index/del", data=("id=%d" % TUNNEL_ID).encode(),
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
print("cleanup:", json.loads(opener.open(req).read().decode()))
