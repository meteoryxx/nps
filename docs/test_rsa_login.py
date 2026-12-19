#!/usr/bin/env python3
"""端到端验证 NPS RSA 加密登录（模拟前端 JSEncrypt 行为）"""
import json
import re
import subprocess
import time
import urllib.request
import http.cookiejar

BASE = "http://127.0.0.1:8090"
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

# 1. 获取登录页
resp = opener.open(BASE + "/login/meteor")
html = resp.read().decode()

# 2. 提取公钥（Go jsValEscaper 输出的 JSON 字符串）
m = re.search(r'var pubKey = (".*?")\s*$', html, re.M)
assert m, "public key not found in login page"
pub = json.loads(m.group(1))
with open("/tmp/pub.pem", "w") as f:
    f.write(pub)
print("public key OK:", pub.splitlines()[0])

# 3. 提取 nonce
m = re.search(r'nonce: ("[A-Za-z0-9]{16}")', html)
assert m, "nonce not found"
nonce = json.loads(m.group(1))
print("nonce:", nonce)

# 4. 构造负载并用 openssl 做 RSA PKCS1v15 加密
payload = json.dumps({"password": "123", "nonce": nonce, "timestamp": int(time.time() * 1000)}).encode()
with open("/tmp/pl.json", "wb") as f:
    f.write(payload)
subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", "/tmp/pub.pem",
                "-in", "/tmp/pl.json", "-out", "/tmp/pl.enc"], check=True)
import base64
b64 = base64.b64encode(open("/tmp/pl.enc", "rb").read()).decode()

# 5. 提交加密登录
data = ("username=admin&password=" + urllib.parse.quote(b64)).encode()
req = urllib.request.Request(BASE + "/login/verify", data=data,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
try:
    resp = opener.open(req)
    print("encrypted login:", resp.read().decode(), "HTTP", resp.status)
except urllib.error.HTTPError as e:
    print("encrypted login FAILED:", e.read().decode(), "HTTP", e.code)

# 6. 加密负载重放攻击应被拒绝（nonce 已被消费）
req = urllib.request.Request(BASE + "/login/verify", data=data,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
try:
    resp = opener.open(req)
    print("replay:", resp.read().decode(), "HTTP", resp.status)
except urllib.error.HTTPError as e:
    print("replay FAILED:", e.read().decode(), "HTTP", e.code)
