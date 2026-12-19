#!/usr/bin/env python3
"""大数据源服务器：/big 流式 N MB，/small 小响应（供性能测试）"""
import http.server
import sys
import threading

TEST_MB = 50

class BigHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/big"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(TEST_MB * 1024 * 1024))
            self.end_headers()
            chunk = b"x" * (256 * 1024)
            total = TEST_MB * 1024 * 1024
            sent = 0
            while sent < total:
                n = min(len(chunk), total - sent)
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

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), BigHandler)
    print("big-source server on %d" % port, flush=True)
    srv.serve_forever()
