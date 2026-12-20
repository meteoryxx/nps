package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/conn"
	"ehang.io/nps/lib/file"
	"github.com/astaxie/beego/logs"
	"golang.org/x/net/http2"
)

// handleHTTP2 处理经 TLS 终止的 HTTP/2 请求（含 gRPC）：通过反向代理转发到桥接后端。
func (s *httpServer) handleHTTP2(w http.ResponseWriter, r *http.Request) {
	host, err := file.GetDb().GetInfoByHost(r.Host, r)
	if err != nil {
		http.Error(w, "host not found: "+r.Host, http.StatusNotFound)
		return
	}
	if !checkHostGuard(w, r, host) {
		return
	}
	if host.AutoHttps && r.TLS == nil {
		http.Redirect(w, r, "https://"+r.Host+r.RequestURI, http.StatusMovedPermanently)
		return
	}
	if host.RedirectURL != "" {
		target := strings.ReplaceAll(host.RedirectURL, "{host}", r.Host)
		target = strings.ReplaceAll(target, "{path}", r.URL.RequestURI())
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		return
	}
	if host.Client == nil {
		http.Error(w, "host has no client", http.StatusBadGateway)
		return
	}
	if host.Client.Cnf.U != "" && host.Client.Cnf.P != "" && !common.CheckAuth(r, host.Client.Cnf.U, host.Client.Cnf.P) {
		w.Header().Set("WWW-Authenticate", `Basic realm="nps"`)
		http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
		return
	}
	if err := s.CheckFlowAndConnNum(host.Client); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer host.Client.AddConn()
	targetAddr, err := host.Target.GetRandomTarget()
	if err != nil {
		http.Error(w, "502 Bad Gateway: no available target", http.StatusBadGateway)
		return
	}
	rp := s.newH2ReverseProxy(host, targetAddr)
	sw := &statusRecorder{ResponseWriter: &secHeaderWriter{ResponseWriter: w, host: host}}
	start := time.Now()
	reqBytes := r.ContentLength
	if reqBytes < 0 {
		reqBytes = 0
	}
	rp.ServeHTTP(sw, r)
	status := sw.status
	if status == 0 {
		status = 200
	}
	recordAccess(respJob{method: r.Method, start: start, host: host, ip: clientIPOf(r), reqLen: reqBytes}, status, sw.bytes)
}

func (s *httpServer) newH2ReverseProxy(host *file.Host, targetAddr string) *httputil.ReverseProxy {
	rt := &tunnelRoundTripper{s: s, host: host, targetAddr: targetAddr}
	return &httputil.ReverseProxy{
		Director: func(r *http.Request) {
			origPath := r.URL.Path
			common.ChangeHostAndHeader(r, host.HostChange, host.HeaderChange, "")
			if host.PathRewrite != "" && strings.HasPrefix(origPath, host.Location) {
				if strings.Contains(host.PathRewrite, "{path}") {
					r.URL.Path = strings.ReplaceAll(host.PathRewrite, "{path}", origPath)
				} else {
					r.URL.Path = host.PathRewrite + origPath[len(host.Location):]
				}
			}
			r.URL.Scheme = "http"
			r.URL.Host = "nps-backend"
		},
		Transport:     rt,
		FlushInterval: -1,
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			if req.Context().Err() != nil {
				return
			}
			logs.Warn("http2 代理请求失败 host=%s: %v", host.Host, err)
			rw.WriteHeader(http.StatusBadGateway)
			_, _ = rw.Write([]byte("502 Bad Gateway: " + err.Error()))
		},
	}
}

func isGRPCRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "application/grpc")
}

type tunnelRoundTripper struct {
	s          *httpServer
	host       *file.Host
	targetAddr string
}

func (rt *tunnelRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	host := rt.host
	grpc := isGRPCRequest(req)
	// gRPC 走明文 HTTP/2（h2c）：必须使用原始 TCP 链路透传字节。
	// 若用 "http" 链路类型，npc 端会按 HTTP/1 逐条 ReadRequest 解析并重写，
	// 破坏 HTTP/2 帧（表现为 502 unexpected EOF）。
	connType := "http"
	if grpc {
		connType = common.CONN_TCP
	}
	lk := conn.NewLink(connType, rt.targetAddr, host.Client.Cnf.Crypt, host.Client.Cnf.Compress, req.RemoteAddr, host.Target.LocalProxy)
	target, err := rt.s.bridge.SendLinkInfo(host.Client.Id, lk, nil)
	if err != nil {
		host.Target.MarkFailure(rt.targetAddr)
		return nil, fmt.Errorf("connect to target %s error: %v", rt.targetAddr, err)
	}
	host.Target.MarkSuccess(rt.targetAddr)
	cc := conn.GetConn(target, lk.Crypt, lk.Compress, host.Client.Rate, true)
	if grpc {
		return rt.roundTripGRPC(req, cc)
	}
	return rt.roundTripHTTP1(req, cc)
}

// roundTripHTTP1 将 HTTP/2 请求转换为 HTTP/1.1 通过桥接发往后端。
func (rt *tunnelRoundTripper) roundTripHTTP1(req *http.Request, cc io.ReadWriteCloser) (*http.Response, error) {
	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = ""
	outReq.URL.Host = ""
	go func() {
		if err := outReq.Write(cc); err != nil {
			_ = cc.Close()
		}
	}()
	done := make(chan struct{})
	var closeOnce sync.Once
	cleanup := func() {
		closeOnce.Do(func() {
			close(done)
			_ = cc.Close()
		})
	}
	go func() {
		select {
		case <-req.Context().Done():
			cleanup()
		case <-done:
		}
	}()
	resp, err := http.ReadResponse(bufio.NewReader(cc), req)
	if err != nil {
		cleanup()
		return nil, err
	}
	resp.Body = &tunnelBody{ReadCloser: resp.Body, cleanup: cleanup}
	return resp, nil
}

// roundTripGRPC 使用明文 HTTP/2（h2c）经桥接连接直连 gRPC 后端，保持流式语义。
func (rt *tunnelRoundTripper) roundTripGRPC(req *http.Request, cc io.ReadWriteCloser) (*http.Response, error) {
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return &flowConn{ReadWriteCloser: cc, fakeAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}}, nil
		},
	}
	done := make(chan struct{})
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			tr.CloseIdleConnections()
			_ = cc.Close()
			close(done)
		})
	}
	go func() {
		select {
		case <-req.Context().Done():
			cleanup()
		case <-done:
		}
	}()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		cleanup()
		return nil, err
	}
	resp.Body = &tunnelBody{ReadCloser: resp.Body, cleanup: cleanup}
	return resp, nil
}

type tunnelBody struct {
	io.ReadCloser
	cleanup func()
	once    sync.Once
}

func (b *tunnelBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.once.Do(b.cleanup)
	}
	return n, err
}

func (b *tunnelBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.cleanup)
	return err
}
