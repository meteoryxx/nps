package conn

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// WsConn 将 WebSocket 连接包装为 net.Conn，用于桥接协议透明传输。
// 读：拼接消息帧；写：每条 Write 作为一个二进制消息帧。
type WsConn struct {
	*websocket.Conn
	RealIP    string
	readFrame io.Reader
}

func NewWsConn(ws *websocket.Conn) *WsConn {
	return &WsConn{Conn: ws}
}

func (c *WsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if c.readFrame == nil {
			mt, r, err := c.NextReader()
			if err != nil {
				return 0, err
			}
			if mt == websocket.CloseMessage {
				return 0, io.EOF
			}
			c.readFrame = r
		}
		n, err := c.readFrame.Read(p)
		switch {
		case n > 0 && err == io.EOF:
			c.readFrame = nil
			return n, nil
		case n > 0:
			return n, err
		case err == io.EOF:
			c.readFrame = nil
			continue
		default:
			return 0, err
		}
	}
}

func (c *WsConn) Write(p []byte) (int, error) {
	w, err := c.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return 0, err
	}
	n, err := w.Write(p)
	if err != nil {
		return n, err
	}
	return n, w.Close()
}

func (c *WsConn) Close() error        { return c.Conn.Close() }
func (c *WsConn) LocalAddr() net.Addr { return c.Conn.NetConn().LocalAddr() }
func (c *WsConn) RemoteAddr() net.Addr {
	if c.RealIP != "" {
		if ip := net.ParseIP(c.RealIP); ip != nil {
			return &net.TCPAddr{IP: ip, Port: 0}
		}
	}
	return c.Conn.NetConn().RemoteAddr()
}
func (c *WsConn) SetDeadline(t time.Time) error {
	_ = c.Conn.SetReadDeadline(t)
	return c.Conn.SetWriteDeadline(t)
}
func (c *WsConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(t) }
func (c *WsConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }

// wsHTTPListener 将 HTTP(S) 升级连接转为 net.Listener 语义
type wsHTTPListener struct {
	acceptCh chan net.Conn
	closeCh  chan struct{}
	addr     net.Addr
	closeOne sync.Once
}

func newWsListener(base net.Listener, useTls bool, cert *tls.Certificate) net.Listener {
	ch := make(chan net.Conn, 16)
	hl := &wsHTTPListener{acceptCh: ch, closeCh: make(chan struct{}), addr: base.Addr()}
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hl.closeCh:
			return
		default:
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c := NewWsConn(ws)
		if realIP := r.Header.Get("X-Real-IP"); realIP != "" && isTrustedProxyIP(r.RemoteAddr) {
			c.RealIP = realIP
		}
		select {
		case ch <- c:
		case <-hl.closeCh:
			_ = ws.Close()
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 15 * time.Second}
	if useTls && cert != nil {
		tlsConfig := &tls.Config{Certificates: []tls.Certificate{*cert}}
		srv.TLSConfig = tlsConfig
		base = tls.NewListener(base, tlsConfig)
	}
	go func() { _ = srv.Serve(base) }()
	go func() {
		<-hl.closeCh
		_ = srv.Close()
	}()
	return hl
}

// NewWSListener 在 base 上提供 WebSocket 桥接监听（明文 WS）
func NewWSListener(base net.Listener) net.Listener {
	return newWsListener(base, false, nil)
}

// NewWSSListener 在 base 上提供 WSS（TLS+WebSocket）桥接监听
func NewWSSListener(base net.Listener, cert tls.Certificate) net.Listener {
	return newWsListener(base, true, &cert)
}

func (hl *wsHTTPListener) Accept() (net.Conn, error) {
	select {
	case c := <-hl.acceptCh:
		return c, nil
	case <-hl.closeCh:
		return nil, io.EOF
	}
}

func (hl *wsHTTPListener) Close() error {
	hl.closeOne.Do(func() { close(hl.closeCh) })
	return nil
}

func (hl *wsHTTPListener) Addr() net.Addr {
	return hl.addr
}

// isTrustedProxyIP 简单信任判断：仅当来自回环/内网时才采信 X-Real-IP
func isTrustedProxyIP(addr string) bool {
	ip := net.ParseIP(hostOnly(addr))
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func hostOnly(addr string) string {
	if i := strings.LastIndex(addr, ":"); i > 0 {
		h := addr[:i]
		if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
			return h[1 : len(h)-1]
		}
		return h
	}
	return addr
}

// DialWS 客户端拨号 WS（urlStr 形如 ws://host:port/path）
func DialWS(urlStr, host string, timeout time.Duration) (*websocket.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	h := http.Header{}
	if host != "" {
		h.Set("Host", host)
	}
	dialer := websocket.Dialer{HandshakeTimeout: timeout}
	return dialer.DialContext(ctx, urlStr, h)
}

// DialWSS 客户端拨号 WSS（TLS+WebSocket）
func DialWSS(urlStr, host, sni string, timeout time.Duration) (*websocket.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	h := http.Header{}
	if host != "" {
		h.Set("Host", host)
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: timeout,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         sni,
		},
	}
	return dialer.DialContext(ctx, urlStr, h)
}
