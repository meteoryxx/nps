package proxy

import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/conn"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/proxyauth"
)

// TestMain 为 file.GetDb() 准备最小 conf：测试二进制运行在临时目录，
// 缺少 conf/*.json 时加载器会直接 panic。
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "nps-proxy-test-")
	if err != nil {
		panic(err)
	}
	common.ConfPath = dir
	confDir := filepath.Join(dir, "conf")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		panic(err)
	}
	for _, name := range []string{"clients.json", "tasks.json", "hosts.json", "global.json"} {
		p := filepath.Join(confDir, name)
		if _, err := os.Stat(p); err != nil {
			if err := os.WriteFile(p, nil, 0644); err != nil {
				panic(err)
			}
		}
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// ---- 测试替身 ----

type noopBridge struct{}

func (b *noopBridge) SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (net.Conn, error) {
	return nil, errors.New("bridge not expected in this test")
}

type fakeAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *fakeAddrConn) RemoteAddr() net.Addr { return c.remote }

func withTestAccounts(t *testing.T, accounts []proxyauth.Input) *proxyauth.Manager {
	t.Helper()
	m := proxyauth.NewManager(t.TempDir())
	for _, a := range accounts {
		if _, err := m.Save(a); err != nil {
			t.Fatalf("save account %s: %v", a.Username, err)
		}
	}
	old := proxyauthManager
	proxyauthManager = func() *proxyauth.Manager { return m }
	t.Cleanup(func() { proxyauthManager = old })
	return m
}

func newEgressTask(mode string) *file.Tunnel {
	return &file.Tunnel{
		Id:       1,
		Mode:     mode,
		ServerIp: "127.0.0.1",
		Port:     19080,
		Client:   file.NewLocalhostClient(),
		Target:   &file.Target{LocalProxy: true},
		Flow:     new(file.Flow),
	}
}

func newClientTask(mode string) *file.Tunnel {
	return &file.Tunnel{
		Id:       1,
		Mode:     mode,
		ServerIp: "127.0.0.1",
		Port:     19080,
		Client:   &file.Client{Id: 1, Cnf: &file.Config{}, Flow: new(file.Flow)},
		Target:   &file.Target{},
		Flow:     new(file.Flow),
	}
}

// ---- 策略判定 ----

func TestIsServerEgressProxy(t *testing.T) {
	for _, mode := range []string{"socks5", "httpProxy", "mixProxy"} {
		if !isServerEgressProxy(newEgressTask(mode)) {
			t.Fatalf("%s on localhost client must be a server egress proxy", mode)
		}
	}
	if isServerEgressProxy(newEgressTask("tcp")) {
		t.Fatal("tcp tunnel must not be treated as egress proxy")
	}
	if isServerEgressProxy(newClientTask("socks5")) {
		t.Fatal("client tunnel must not be treated as egress proxy")
	}
	if isServerEgressProxy(nil) {
		t.Fatal("nil task must not be treated as egress proxy")
	}
}

func TestParseRequireAuth(t *testing.T) {
	for _, v := range []string{"false", "FALSE", "0", "no", "off", " false "} {
		if parseRequireAuth(v) {
			t.Fatalf("%q must disable the requirement", v)
		}
	}
	for _, v := range []string{"", "true", "1", "yes", "anything"} {
		if !parseRequireAuth(v) {
			t.Fatalf("%q must keep the requirement", v)
		}
	}
}

func TestRequireAccountAuth(t *testing.T) {
	withTestAccounts(t, nil)
	if !requireAccountAuth(newEgressTask("socks5")) {
		t.Fatal("egress proxy without accounts must require auth by default")
	}
	if requireAccountAuth(newClientTask("socks5")) {
		t.Fatal("client tunnel without accounts must not require auth")
	}

	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	if !requireAccountAuth(newClientTask("socks5")) {
		t.Fatal("tunnel that has accounts must require auth")
	}
}

func TestRequireAccountAuthConfigSwitch(t *testing.T) {
	withTestAccounts(t, nil)
	old := proxyRequireAuthConfig
	t.Cleanup(func() { proxyRequireAuthConfig = old })

	proxyRequireAuthConfig = func() bool { return false }
	if requireAccountAuth(newEgressTask("socks5")) {
		t.Fatal("proxy_require_auth=false must disable the requirement")
	}
	proxyRequireAuthConfig = func() bool { return true }
	if !requireAccountAuth(newEgressTask("socks5")) {
		t.Fatal("proxy_require_auth=true must require accounts")
	}
}

func TestProxyDestPolicyGate(t *testing.T) {
	withTestAccounts(t, nil)
	egress := newEgressTask("socks5")
	p := proxyDestPolicy(egress)
	if p == nil {
		t.Fatal("egress proxy must be gated by the dest policy")
	}
	if err := p.Check("127.0.0.1:80"); err == nil {
		t.Fatal("loopback destination must be denied")
	}
	if err := p.Check("8.8.8.8:443"); err != nil {
		t.Fatalf("public destination must be allowed: %v", err)
	}
	if err := p.Check("8.8.8.8:" + strconv.Itoa(egress.Port)); err == nil {
		t.Fatal("the tunnel's own listening port must be denied")
	}
	if proxyDestPolicy(newClientTask("socks5")) != nil {
		t.Fatal("client tunnel must not be gated by the dest policy")
	}

	egress.ProxyAllowPrivate = true
	p2 := proxyDestPolicy(egress)
	if err := p2.Check("192.168.1.5:22"); err != nil {
		t.Fatalf("proxy_allow_private must open private destinations: %v", err)
	}
	if err := p2.Check("8.8.8.8:" + strconv.Itoa(egress.Port)); err == nil {
		t.Fatal("own ports must stay denied even with proxy_allow_private")
	}
}

func TestAllowSource(t *testing.T) {
	task := newEgressTask("socks5")
	if !allowSource(task, "8.8.8.8:1234") {
		t.Fatal("empty whitelist must allow every source")
	}
	task.ProxyIPWhitelist = "10.0.0.0/8"
	if !allowSource(task, "10.1.2.3:1234") {
		t.Fatal("CIDR entry must allow the source")
	}
	if allowSource(task, "8.8.8.8:1234") {
		t.Fatal("source outside the whitelist must be denied")
	}
}

// ---- SOCKS5 协议层 ----

func socks5Greet(t *testing.T, c net.Conn, methods []byte) []byte {
	t.Helper()
	greeting := append([]byte{5, byte(len(methods))}, methods...)
	if _, err := c.Write(greeting); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	sel := make([]byte, 2)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, sel); err != nil {
		t.Fatalf("read method selection: %v", err)
	}
	return sel
}

func socks5Auth(t *testing.T, c net.Conn, user, pass string) []byte {
	t.Helper()
	frame := []byte{userAuthVersion, byte(len(user))}
	frame = append(frame, user...)
	frame = append(frame, byte(len(pass)))
	frame = append(frame, pass...)
	if _, err := c.Write(frame); err != nil {
		t.Fatalf("write auth frame: %v", err)
	}
	reply := make([]byte, 2)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("read auth reply: %v", err)
	}
	return reply
}

func TestSocks5AccountAuth(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	s := NewSock5ModeServer(&noopBridge{}, newEgressTask("socks5"))

	// 客户端不支持用户名密码认证 → 无可用方法
	c1, c2 := net.Pipe()
	go func() { s.handleConn(c1) }()
	sel := socks5Greet(t, c2, []byte{0x00})
	if sel[0] != 5 || sel[1] != 0xFF {
		t.Fatalf("expect no acceptable methods, got %v", sel)
	}
	_ = c2.Close()

	// 密码错误
	c1, c2 = net.Pipe()
	go func() { s.handleConn(c1) }()
	if sel = socks5Greet(t, c2, []byte{0x02}); sel[1] != UserPassAuth {
		t.Fatalf("expect username/password method, got %v", sel)
	}
	if reply := socks5Auth(t, c2, "u", "bad"); reply[1] != authFailure {
		t.Fatalf("expect auth failure, got %v", reply)
	}
	_ = c2.Close()

	// 密码正确
	c1, c2 = net.Pipe()
	go func() { s.handleConn(c1) }()
	if sel = socks5Greet(t, c2, []byte{0x02}); sel[1] != UserPassAuth {
		t.Fatalf("expect username/password method, got %v", sel)
	}
	if reply := socks5Auth(t, c2, "u", "p"); reply[1] != authSuccess {
		t.Fatalf("expect auth success, got %v", reply)
	}
	_ = c2.Close()
}

func TestSocks5LegacyNoAuthPreserved(t *testing.T) {
	withTestAccounts(t, nil)
	s := NewSock5ModeServer(&noopBridge{}, newClientTask("socks5"))
	c1, c2 := net.Pipe()
	go func() { s.handleConn(c1) }()
	sel := socks5Greet(t, c2, []byte{0x00})
	if sel[1] != 0 {
		t.Fatalf("legacy tunnel must keep the no-auth method, got %v", sel)
	}
	_ = c2.Close()
}

func TestSocks5AccountConnLimit(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true, MaxConn: 1}})
	s := NewSock5ModeServer(&noopBridge{}, newEgressTask("socks5"))

	// 第一条连接占用并发槽位
	c1, c2 := net.Pipe()
	go func() { s.handleConn(c1) }()
	if sel := socks5Greet(t, c2, []byte{0x02}); sel[1] != UserPassAuth {
		t.Fatalf("expect username/password method, got %v", sel)
	}
	if reply := socks5Auth(t, c2, "u", "p"); reply[1] != authSuccess {
		t.Fatalf("first connection must authenticate, got %v", reply)
	}

	// 第二条连接必须被并发上限拒绝
	c3, c4 := net.Pipe()
	go func() { s.handleConn(c3) }()
	if sel := socks5Greet(t, c4, []byte{0x02}); sel[1] != UserPassAuth {
		t.Fatalf("expect username/password method, got %v", sel)
	}
	if reply := socks5Auth(t, c4, "u", "p"); reply[1] != authFailure {
		t.Fatalf("second connection must be rejected by the conn limit, got %v", reply)
	}
	_ = c4.Close()
	_ = c2.Close()
}

func TestSocks5SourceWhitelistDenied(t *testing.T) {
	withTestAccounts(t, nil)
	task := newEgressTask("socks5")
	task.ProxyIPWhitelist = "10.0.0.0/8"
	s := NewSock5ModeServer(&noopBridge{}, task)

	c1, c2 := net.Pipe()
	go func() {
		s.handleConn(&fakeAddrConn{Conn: c1, remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 5000}})
	}()
	// 服务端在读取握手之前就拒绝，net.Pipe 无缓冲，握手写入必须放到协程里
	go func() { _, _ = c2.Write([]byte{5, 1, 0}) }()
	sel := make([]byte, 2)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c2, sel); err != nil {
		t.Fatalf("read refusal: %v", err)
	}
	if sel[1] != 0xFF {
		t.Fatalf("source outside the whitelist must be refused, got %v", sel)
	}
	_ = c2.Close()
}

func TestSocks5DestPolicyDeniesPrivate(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	s := NewSock5ModeServer(&noopBridge{}, newEgressTask("socks5"))

	c1, c2 := net.Pipe()
	go func() { s.handleConn(c1) }()
	if sel := socks5Greet(t, c2, []byte{0x02}); sel[1] != UserPassAuth {
		t.Fatalf("expect username/password method, got %v", sel)
	}
	if reply := socks5Auth(t, c2, "u", "p"); reply[1] != authSuccess {
		t.Fatalf("expect auth success, got %v", reply)
	}
	// CONNECT 127.0.0.1:80
	if _, err := c2.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatalf("write request: %v", err)
	}
	head := make([]byte, 4)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c2, head); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if head[1] != notAllowed {
		t.Fatalf("private destination must be refused, got rep=%d", head[1])
	}
	_ = c2.Close()
}

func TestSocks5UDPAssociateDeniedForEgress(t *testing.T) {
	withTestAccounts(t, nil)
	s := NewSock5ModeServer(&noopBridge{}, newEgressTask("socks5"))

	c1, c2 := net.Pipe()
	go func() { s.handleConn(c1) }()
	if sel := socks5Greet(t, c2, []byte{0x00}); sel[1] != 0 {
		t.Fatalf("expect no-auth method, got %v", sel)
	}
	// 服务端只读 3 字节请求头就拒绝，net.Pipe 无缓冲，请求写入必须放到协程里
	go func() { _, _ = c2.Write([]byte{5, 3, 0, 1, 127, 0, 0, 1, 0, 80}) }()
	head := make([]byte, 4)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c2, head); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if head[1] != notAllowed {
		t.Fatalf("UDP ASSOCIATE must be refused on a server egress proxy, got rep=%d", head[1])
	}
	_ = c2.Close()
}

func TestSocks5UDPAssociateStillWorksForClientTunnel(t *testing.T) {
	withTestAccounts(t, nil)
	s := NewSock5ModeServer(&noopBridge{}, newClientTask("socks5"))

	c1, c2 := net.Pipe()
	go func() {
		s.handleConn(&fakeAddrConn{Conn: c1, remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5000}})
	}()
	if sel := socks5Greet(t, c2, []byte{0x00}); sel[1] != 0 {
		t.Fatalf("expect no-auth method, got %v", sel)
	}
	if _, err := c2.Write([]byte{5, 3, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatalf("write associate request: %v", err)
	}
	head := make([]byte, 4)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c2, head); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if head[1] != succeeded {
		t.Fatalf("client tunnel must keep UDP ASSOCIATE, got rep=%d", head[1])
	}
	_ = c2.Close()
}

// ---- HTTP 代理协议层 ----

func httpProxyRequest(t *testing.T, s *TunnelModeServer, raw string) string {
	t.Helper()
	c1, c2 := net.Pipe()
	go func() { _ = ProcessHttp(conn.NewConn(c1), s) }()
	if _, err := c2.Write([]byte(raw)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c2)
	_ = c2.Close()
	return string(b)
}

func TestHttpProxyAccountAuthAndDestPolicy(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	s := NewTunnelModeServer(ProcessHttp, &noopBridge{}, newEgressTask("httpProxy"))

	// 无认证头 → 407
	resp := httpProxyRequest(t, s, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if !strings.Contains(resp, "407") {
		t.Fatalf("expect 407 without credentials, got %q", resp)
	}

	// 密码错误 → 407
	bad := base64.StdEncoding.EncodeToString([]byte("u:bad"))
	resp = httpProxyRequest(t, s,
		"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic "+bad+"\r\n\r\n")
	if !strings.Contains(resp, "407") {
		t.Fatalf("expect 407 for wrong password, got %q", resp)
	}

	// 认证通过但目标是内网 → 403
	good := base64.StdEncoding.EncodeToString([]byte("u:p"))
	resp = httpProxyRequest(t, s,
		"GET http://127.0.0.1:8080/ HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nProxy-Authorization: Basic "+good+"\r\n\r\n")
	if !strings.Contains(resp, "403") {
		t.Fatalf("expect 403 for a private destination, got %q", resp)
	}
}

func TestHttpProxyLegacyNoAccountAuth(t *testing.T) {
	withTestAccounts(t, nil)
	task := newClientTask("httpProxy")
	// 用目标 ACL 拒绝，避免测试进入 DealClient
	task.DestAclMode = file.AclWhite
	task.DestAcl = "allowed.example.com"
	s := NewTunnelModeServer(ProcessHttp, &noopBridge{}, task)
	resp := httpProxyRequest(t, s, "GET http://denied.example.com/ HTTP/1.1\r\nHost: denied.example.com\r\n\r\n")
	if strings.Contains(resp, "407") {
		t.Fatalf("legacy tunnel must not demand proxy credentials, got %q", resp)
	}
}

// ---- 域名目标：先解析再校验 ----

func withTestLookup(t *testing.T, fn func(string) ([]net.IP, error)) {
	t.Helper()
	old := egressLookupIP
	egressLookupIP = fn
	t.Cleanup(func() { egressLookupIP = old })
}

func TestSocks5DestPolicyDeniesDomainResolvingToPrivate(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	withTestLookup(t, func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil })
	s := NewSock5ModeServer(&noopBridge{}, newEgressTask("socks5"))

	c1, c2 := net.Pipe()
	go func() { s.handleConn(c1) }()
	if sel := socks5Greet(t, c2, []byte{0x02}); sel[1] != UserPassAuth {
		t.Fatalf("expect username/password method, got %v", sel)
	}
	if reply := socks5Auth(t, c2, "u", "p"); reply[1] != authSuccess {
		t.Fatalf("expect auth success, got %v", reply)
	}
	host := "evil.example.com"
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, 0, 80)
	if _, err := c2.Write(req); err != nil {
		t.Fatalf("write request: %v", err)
	}
	head := make([]byte, 4)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c2, head); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if head[1] != notAllowed {
		t.Fatalf("domain resolving to loopback must be refused, got rep=%d", head[1])
	}
	_ = c2.Close()
}

func TestSocks5ClientTunnelKeepsDomainTarget(t *testing.T) {
	withTestAccounts(t, nil)
	withTestLookup(t, func(string) ([]net.IP, error) { t.Fatal("client tunnel must not resolve"); return nil, nil })
	task := newClientTask("socks5")
	// 用目标 ACL 拒绝，避免测试进入 DealClient
	task.DestAclMode = file.AclBlack
	task.DestAcl = "blocked.example.com"
	s := NewSock5ModeServer(&noopBridge{}, task)

	c1, c2 := net.Pipe()
	go func() { s.handleConn(c1) }()
	if sel := socks5Greet(t, c2, []byte{0x00}); sel[1] != 0 {
		t.Fatalf("expect no-auth method, got %v", sel)
	}
	host := "blocked.example.com"
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, 0, 80)
	if _, err := c2.Write(req); err != nil {
		t.Fatalf("write request: %v", err)
	}
	head := make([]byte, 4)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c2, head); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if head[1] != notAllowed {
		t.Fatalf("dest acl must refuse the target, got rep=%d", head[1])
	}
	_ = c2.Close()
}

func TestHttpProxyDestPolicyDeniesDomainResolvingToPrivate(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	withTestLookup(t, func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("192.168.1.10")}, nil })
	s := NewTunnelModeServer(ProcessHttp, &noopBridge{}, newEgressTask("httpProxy"))

	good := base64.StdEncoding.EncodeToString([]byte("u:p"))
	resp := httpProxyRequest(t, s,
		"GET http://evil.example.com/ HTTP/1.1\r\nHost: evil.example.com\r\nProxy-Authorization: Basic "+good+"\r\n\r\n")
	if !strings.Contains(resp, "403") {
		t.Fatalf("domain resolving to a private address must get 403, got %q", resp)
	}
}

// ---- 隧道级来源 IP 白名单：HTTP 代理与混合代理 ----

func TestHttpProxySourceWhitelistDenied(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	task := newEgressTask("httpProxy")
	task.ProxyIPWhitelist = "10.0.0.0/8"
	s := NewTunnelModeServer(ProcessHttp, &noopBridge{}, task)

	c1, c2 := net.Pipe()
	go func() {
		_ = ProcessHttp(conn.NewConn(&fakeAddrConn{Conn: c1, remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 5000}}), s)
	}()
	go func() { _, _ = c2.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")) }()
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c2)
	_ = c2.Close()
	if !strings.Contains(string(b), "403") {
		t.Fatalf("http proxy source outside the whitelist must get 403, got %q", string(b))
	}
}

func TestHttpProxySourceWhitelistAllowed(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	task := newEgressTask("httpProxy")
	task.ProxyIPWhitelist = "10.0.0.0/8"
	s := NewTunnelModeServer(ProcessHttp, &noopBridge{}, task)

	c1, c2 := net.Pipe()
	go func() {
		_ = ProcessHttp(conn.NewConn(&fakeAddrConn{Conn: c1, remote: &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 5000}}), s)
	}()
	go func() { _, _ = c2.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")) }()
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c2)
	_ = c2.Close()
	// 命中白名单：必须继续走账号认证（无凭证 → 407），而不是 403
	if !strings.Contains(string(b), "407") {
		t.Fatalf("http proxy source inside the whitelist must reach account auth, got %q", string(b))
	}
}

func TestMixProxyHttpSourceWhitelistDenied(t *testing.T) {
	withTestAccounts(t, []proxyauth.Input{{TunnelId: 1, Username: "u", Password: "p", Enabled: true}})
	task := newEgressTask("mixProxy")
	task.ProxyIPWhitelist = "10.0.0.0/8"
	s := NewMixModeServer(&noopBridge{}, task)

	c1, c2 := net.Pipe()
	go func() {
		s.handleConn(&fakeAddrConn{Conn: c1, remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 5000}})
	}()
	go func() { _, _ = c2.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")) }()
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c2)
	_ = c2.Close()
	if !strings.Contains(string(b), "403") {
		t.Fatalf("mix proxy http branch must honour the source whitelist, got %q", string(b))
	}
}

func TestSocks5SourceWhitelistDrainsBeforeClose(t *testing.T) {
	withTestAccounts(t, nil)
	task := newEgressTask("socks5")
	task.ProxyIPWhitelist = "10.0.0.0/8"
	s := NewSock5ModeServer(&noopBridge{}, task)

	c1, c2 := net.Pipe()
	go func() {
		s.handleConn(&fakeAddrConn{Conn: c1, remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 5000}})
	}()
	werr := make(chan error, 1)
	go func() { _, err := c2.Write([]byte{5, 1, 0}); werr <- err }()
	sel := make([]byte, 2)
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c2, sel); err != nil {
		t.Fatalf("read refusal: %v", err)
	}
	if sel[1] != 0xFF {
		t.Fatalf("source outside the whitelist must be refused, got %v", sel)
	}
	if err := <-werr; err != nil {
		t.Fatalf("server must drain the client handshake before closing, write failed: %v", err)
	}
	_ = c2.Close()
}
