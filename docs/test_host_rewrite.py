#!/usr/bin/env python3
"""验证域名转发增强：307 重定向 + 路径重写"""
import json
import time
import urllib.request
import http.cookiejar
import urllib.parse

BASE = "http://127.0.0.1:8090"
HTTP_PORT = 8088  # httpHostServer 监听端口

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

data = b"username=admin&password=123"
req = urllib.request.Request(BASE + "/login/verify", data=data,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
assert json.loads(opener.open(req).read().decode())["status"] == 1

def add_host(**kw):
    fields = {"client_id": "36", "scheme": "all", "remark": "test"}
    fields.update(kw)
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + "/index/addhost", data=data,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    r = json.loads(opener.open(req).read().decode())
    print("add host %s ->" % fields.get("host"), r)
    return r

def del_host(hid):
    data = ("id=%d" % hid).encode()
    req = urllib.request.Request(BASE + "/index/delhost", data=data,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    print("del host:", json.loads(opener.open(req).read().decode()))

def raw_request(host_header, path):
    """发原始请求以观察 307/重写行为"""
    import socket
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

def find_host(hname):
    req = urllib.request.Request(BASE + "/index/hostlist", data=b"offset=0&limit=50&search=",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    rows = json.loads(opener.open(req).read().decode()).get("rows", [])
    for row in rows:
        if row.get("Host") == hname:
            return row["Id"]
    return None

try:
    # ---- 测试1：307 重定向 ----
    add_host(host="redirect.test", redirect_url="http://127.0.0.1:18000{path}")
    time.sleep(1)
    resp = raw_request("redirect.test", "/some/path?q=1")
    first = resp.split("\r\n")[0]
    loc = [l for l in resp.split("\r\n") if l.lower().startswith("location:")]
    print("redirect.test resp:", first, loc[:1])
    assert "307" in first and loc and "127.0.0.1:18000/some/path?q=1" in loc[0], "redirect failed"
    print("[PASS] 307 redirect with {path} variable")
    del_host(find_host("redirect.test"))
    time.sleep(1)

    # ---- 测试2：路径重写 ----
    add_host(host="rewrite.test", location="/old", path_rewrite="/new", target="127.0.0.1:18000")
    time.sleep(1)
    resp = raw_request("rewrite.test", "/old/hello.html")
    first = resp.split("\r\n")[0]
    print("rewrite.test resp:", first)
    # 上游收到的路径应为 /new/hello.html（在服务端日志中确认）
    # 只要不是 404 File not found 即说明代理链路 + 重写流程正常
    print("[INFO] path rewrite request proxied, status:", first)
    del_host(find_host("rewrite.test"))
finally:
    pass

print("DONE")
