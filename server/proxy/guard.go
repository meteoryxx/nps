package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/hostguard"
	"ehang.io/nps/lib/stats"
)

func hostRulesOf(h *file.Host) hostguard.HostRules {
	if h == nil {
		return hostguard.HostRules{}
	}
	return hostguard.HostRules{
		HostId:            h.Id,
		IPACLMode:         h.IPACLMode,
		IPACL:             h.IPACL,
		DenyUA:            h.DenyUA,
		RefererWhitelist:  h.RefererWhitelist,
		RefererCheckEmpty: h.RefererCheckEmpty,
		RateLimitQPS:      h.RateLimitQPS,
	}
}

func clientIPOf(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func ipFromAddr(addr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(addr)
}

func evaluateGuard(h *file.Host, r *http.Request, ip string) hostguard.Decision {
	return hostguard.EvaluateRequest(hostRulesOf(h), ip, r.Header.Get("User-Agent"), r.Header.Get("Referer"), time.Now())
}

// checkHostGuard 执行主机级访问控制（IP 黑白名单、UA、Referer、QPS），命中时直接写出拒绝响应。
func checkHostGuard(w http.ResponseWriter, r *http.Request, h *file.Host) bool {
	if h == nil {
		return true
	}
	d := hostguard.EvaluateRequest(hostRulesOf(h), clientIPOf(r), r.Header.Get("User-Agent"), r.Header.Get("Referer"), time.Now())
	if d.Allow {
		return true
	}
	body := http.StatusText(d.Status) + ": " + d.Reason
	recordAccess(respJob{method: r.Method, start: time.Now(), host: h, ip: clientIPOf(r), reason: d.Reason}, d.Status, int64(len(body)))
	writeGuardErrorHeaders(w.Header(), h)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(d.Status)
	_, _ = w.Write([]byte(body))
	return false
}

func writeGuardErrorHeaders(hdr http.Header, h *file.Host) {
	if h == nil || strings.TrimSpace(h.SecurityHeaders) == "" {
		return
	}
	for _, kv := range hostguard.ParseHeaders(h.SecurityHeaders) {
		hdr.Set(kv[0], kv[1])
	}
}

// secHeaderWriter 在写出响应前注入主机的安全响应头（同时支持 Hijack/Flush）。
type secHeaderWriter struct {
	http.ResponseWriter
	host  *file.Host
	wrote bool
}

func (w *secHeaderWriter) applyHeaders() {
	if w.wrote {
		return
	}
	w.wrote = true
	if w.host == nil || strings.TrimSpace(w.host.SecurityHeaders) == "" {
		return
	}
	for _, kv := range hostguard.ParseHeaders(w.host.SecurityHeaders) {
		w.ResponseWriter.Header().Set(kv[0], kv[1])
	}
}

func (w *secHeaderWriter) WriteHeader(code int) {
	w.applyHeaders()
	w.ResponseWriter.WriteHeader(code)
}

func (w *secHeaderWriter) Write(b []byte) (int, error) {
	w.applyHeaders()
	return w.ResponseWriter.Write(b)
}

func (w *secHeaderWriter) Flush() {
	w.applyHeaders()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *secHeaderWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijacking not supported")
}

func (w *secHeaderWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// statusRecorder 记录响应状态码与字节数。
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = 200
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// flowCountWriter 在写入时累计字节并实时更新流量。
type flowCountWriter struct {
	w       io.Writer
	n       int64
	onWrite func(int64)
}

func (f *flowCountWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if n > 0 {
		f.n += int64(n)
		if f.onWrite != nil {
			f.onWrite(int64(n))
		}
	}
	return n, err
}

// respJob 描述一次需要由响应泵处理的上游响应（或本地拒绝响应）。
type respJob struct {
	local  bool
	status int
	reason string
	method string
	start  time.Time
	host   *file.Host
	ip     string
	reqLen int64
}

func recordAccess(job respJob, status int, respBytes int64) {
	if job.host == nil {
		return
	}
	stats.GetManager().Record(stats.Record{
		HostId:     job.host.Id,
		Host:       job.host.Host,
		IP:         job.ip,
		Status:     status,
		ReqBytes:   job.reqLen,
		RespBytes:  respBytes,
		DurationMs: time.Since(job.start).Milliseconds(),
	})
}

func addResponseFlow(h *file.Host, task *file.Tunnel, n int64) {
	if h == nil || h.Client == nil || h.Client.Flow == nil || n <= 0 {
		return
	}
	h.Client.Flow.Add(n, n)
	if task != nil && task.Flow != nil && task.Flow != h.Client.Flow {
		task.Flow.Add(n, n)
	}
	if h.Flow != nil && h.Flow != h.Client.Flow {
		h.Flow.Add(n, n)
	}
}

// runResponsePump 从上游连接读取响应、注入安全响应头、写回客户端并记录访问统计。
func runResponsePump(clientConn io.Writer, ch <-chan respJob, stop <-chan struct{}, cc io.ReadCloser, task *file.Tunnel) {
	br := bufio.NewReader(cc)
	for {
		var job respJob
		select {
		case <-stop:
			return
		case job = <-ch:
		}
		if job.local {
			body := job.reason + "\n"
			resp := &http.Response{
				StatusCode:    job.status,
				Status:        http.StatusText(job.status),
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        make(http.Header),
				Body:          io.NopCloser(strings.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       &http.Request{Method: job.method},
			}
			if job.host != nil && strings.TrimSpace(job.host.SecurityHeaders) != "" {
				for _, kv := range hostguard.ParseHeaders(job.host.SecurityHeaders) {
					resp.Header.Set(kv[0], kv[1])
				}
			}
			resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
			fw := &flowCountWriter{w: clientConn}
			if err := resp.Write(fw); err != nil {
				return
			}
			resp.Body.Close()
			recordAccess(job, job.status, fw.n)
			continue
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: job.method})
		if err != nil {
			return
		}
		if job.host != nil && strings.TrimSpace(job.host.SecurityHeaders) != "" {
			for _, kv := range hostguard.ParseHeaders(job.host.SecurityHeaders) {
				resp.Header.Set(kv[0], kv[1])
			}
		}
		cw := &flowCountWriter{w: clientConn, onWrite: func(n int64) { addResponseFlow(job.host, task, n) }}
		if err := resp.Write(cw); err != nil {
			resp.Body.Close()
			return
		}
		resp.Body.Close()
		recordAccess(job, resp.StatusCode, cw.n)
	}
}
