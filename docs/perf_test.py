#!/usr/bin/env python3
"""
NPS 隧道速度与性能测试（无 iperf3 依赖）
测试项：
  1. 直连基线吞吐（本地回环 -> 8080 上游服务）
  2. 隧道吞吐（经 18000 隧道）
  3. 连接延迟（TCP 握手 + HTTP 首字节）
  4. 并发连接（10/30 并发 GET）
  5. 服务端进程资源采样（CPU/内存）
"""
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request

BASE = "http://127.0.0.1:8090"
DIRECT_PORT = 8080     # npc 本地上游（python http.server 在 npc 侧提供）
TUNNEL_PORT = 18000    # nps 隧道入口
TEST_MB = 20           # 吞吐测试数据量

results = {}

def fmt_mbps(nbytes, sec):
    return nbytes / sec / 1024 / 1024

# ---------- 用 python http.server 作为大数据源（8081，直连宿主 localhost） ----------
class BigHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/big"):
            # 流式发送 TEST_MB 数据
            self.send_response(200)
            self.send_header("Content-Length", str(TEST_MB * 1024 * 1024))
            self.end_headers()
            chunk = b"x" * (256 * 1024)
            sent = 0
            while sent < TEST_MB * 1024 * 1024:
                n = min(len(chunk), TEST_MB * 1024 * 1024 - sent)
                self.wfile.write(chunk[:n])
                sent += n
        elif self.path.startswith("/small"):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *a):
        pass

def start_server(port):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), BigHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

# ---------- 吞吐测试 ----------
def throughput(url, name):
    total = 0
    start = time.time()
    try:
        resp = urllib.request.urlopen(url, timeout=120)
        while True:
            data = resp.read(256 * 1024)
            if not data:
                break
            total += len(data)
        sec = time.time() - start
        return {"bytes": total, "sec": round(sec, 2), "mbps": round(fmt_mbps(total, sec), 2)}
    except Exception as e:
        return {"error": str(e)}

# ---------- 延迟测试 ----------
def latency(url, count=20):
    lats = []
    for _ in range(count):
        t0 = time.time()
        try:
            urllib.request.urlopen(url, timeout=5).read()
        except Exception:
            pass
        lats.append((time.time() - t0) * 1000)
        time.sleep(0.05)
    lats.sort()
    return {"avg_ms": round(sum(lats) / len(lats), 2),
            "p95_ms": round(lats[int(len(lats) * 0.95)], 2),
            "min_ms": round(lats[0], 2)}

# ---------- 并发测试 ----------
def concurrency(url, workers=10, per=5):
    errs = [0]
    times = []
    lock = threading.Lock()
    def worker():
        for _ in range(per):
            t0 = time.time()
            try:
                urllib.request.urlopen(url, timeout=10).read()
            except Exception:
                with lock:
                    errs[0] += 1
            with lock:
                times.append((time.time() - t0) * 1000)
    ths = [threading.Thread(target=worker) for _ in range(workers)]
    t0 = time.time()
    for t in ths: t.start()
    for t in ths: t.join()
    wall = time.time() - t0
    return {"workers": workers, "total_req": workers * per, "errors": errs[0],
            "wall_sec": round(wall, 2), "rps": round(workers * per / wall, 1),
            "avg_ms": round(sum(times) / len(times), 2)}

# ---------- nps 进程资源 ----------
def nps_resources():
    out = subprocess.run(["bash", "-c",
        "p=$(pgrep -x nps3 | tail -1); "
        "if [ -n \"$p\" ]; then "
        "cat /proc/$p/stat | awk '{print \"utime\",$14,\"stime\",$15}'; "
        "grep VmRSS /proc/$p/status; "
        "fi"], capture_output=True, text=True)
    return out.stdout.strip()

def main():
    print("=== NPS 隧道速度与性能测试 ===")
    print("数据量: %d MB / 项" % TEST_MB)

    # 直连基线（直接打 npc 本地 8080 —— WSL 内直接访问）
    print("\n[1/4] 直连基线 (127.0.0.1:8080)...")
    results["direct"] = throughput("http://127.0.0.1:8080/big", "direct")
    print("  ", results["direct"])

    print("[2/4] 隧道吞吐 (127.0.0.1:18000 经 nps+npc)...")
    results["tunnel"] = throughput("http://127.0.0.1:18000/big", "tunnel")
    print("  ", results["tunnel"])

    print("[3/4] 延迟 (20次 small 请求)...")
    results["lat_direct"] = latency("http://127.0.0.1:8080/small")
    results["lat_tunnel"] = latency("http://127.0.0.1:18000/small")
    print("  direct:", results["lat_direct"])
    print("  tunnel:", results["lat_tunnel"])

    print("[4/4] 并发 (10 并发 x 5 请求)...")
    results["conc_direct"] = concurrency("http://127.0.0.1:8080/small")
    results["conc_tunnel"] = concurrency("http://127.0.0.1:18000/small")
    print("  direct:", results["conc_direct"])
    print("  tunnel:", results["conc_tunnel"])

    results["nps_proc"] = nps_resources()

    with open("/tmp/nps_perf.json", "w") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print("\n=== 结果已存 /tmp/nps_perf.json ===")
    print(json.dumps(results, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
