package proxy

import (
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/conn"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/proxyauth"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/logs"
)

// proxyauthManager 是代理账号管理器入口（测试可替换为临时目录实例）。
var proxyauthManager = func() *proxyauth.Manager { return proxyauth.GetManager() }

// proxyRequireAuthConfig 读取 nps.conf 的 proxy_require_auth；缺省视为开启。
var proxyRequireAuthConfig = func() bool {
	if beego.AppConfig == nil {
		return true
	}
	return parseRequireAuth(beego.AppConfig.String("proxy_require_auth"))
}

func parseRequireAuth(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "false", "0", "no", "off":
		return false
	}
	return true
}

func isProxyMode(mode string) bool {
	switch mode {
	case "socks5", "httpProxy", "mixProxy":
		return true
	}
	return false
}

// isServerEgressProxy 判断是否为「服务端出网代理」：本机客户端 + 代理模式。
// 这类隧道由 nps 服务端自己 net.Dial 出网，不需要任何 npc 在线。
func isServerEgressProxy(t *file.Tunnel) bool {
	if t == nil || t.Client == nil || !isProxyMode(t.Mode) {
		return false
	}
	return t.Client.Id == common.LOCALHOST_CLIENT_ID
}

func proxyAccountsExist(t *file.Tunnel) bool {
	if t == nil || t.Id == 0 {
		return false
	}
	return proxyauthManager().CountByTunnel(t.Id) > 0
}

// requireAccountAuth 判断该隧道是否必须通过代理账号认证：
// 配了账号的隧道一律要求；服务端出网代理在 proxy_require_auth 开启时强制要求。
func requireAccountAuth(t *file.Tunnel) bool {
	if t == nil {
		return false
	}
	if proxyAccountsExist(t) {
		return true
	}
	return isServerEgressProxy(t) && proxyRequireAuthConfig()
}

// RequireAccountAuth 导出给控制器与 API 使用：判断该隧道是否必须走代理账号认证。
func RequireAccountAuth(t *file.Tunnel) bool {
	return requireAccountAuth(t)
}

// EnsureAccountAuth 供 server.AddTask 调用：服务端出网代理必须至少配置一个代理账号。
func EnsureAccountAuth(t *file.Tunnel) error {
	if !requireAccountAuth(t) || proxyAccountsExist(t) {
		return nil
	}
	return errors.New("服务端出网代理必须至少配置一个代理账号（可在隧道页面添加；或将 nps.conf 的 proxy_require_auth 设为 false 关闭强制）")
}

func appConfigInt(key string, def int) int {
	if beego.AppConfig == nil {
		return def
	}
	if v, err := beego.AppConfig.Int(key); err == nil {
		return v
	}
	return def
}

// npsOwnPorts 返回 nps 自身监听端口，代理不允许访问（防止自攻与横向打管理面）。
func npsOwnPorts(extra ...int) []int {
	ports := []int{
		appConfigInt("web_port", 0),
		appConfigInt("bridge_port", 0),
		appConfigInt("tls_bridge_port", 8025),
		appConfigInt("http_proxy_port", 0),
		appConfigInt("https_proxy_port", 0),
	}
	if p := appConfigInt("p2p_port", 0); p > 0 {
		ports = append(ports, p, p+1, p+2)
	}
	return append(ports, extra...)
}

// proxyDestPolicy 返回目标防滥用策略；仅服务端出网代理生效，其余隧道返回 nil（保持既有行为）。
func proxyDestPolicy(t *file.Tunnel) *proxyauth.DestPolicy {
	if !isServerEgressProxy(t) {
		return nil
	}
	return proxyauth.NewDestPolicy(t.ProxyAllowPrivate, npsOwnPorts(t.Port))
}

// egressLookupIP 是出网代理的域名解析入口（测试可替换）。
var egressLookupIP = net.LookupIP

// egressTarget 校验目标地址并返回实际拨号地址；非服务端出网代理原样返回。
// 域名会先解析再校验，返回解析出的 IP:port，避免用指向内网的域名或 DNS 重绑定绕过。
func egressTarget(t *file.Tunnel, addr string) (string, error) {
	p := proxyDestPolicy(t)
	if p == nil {
		return addr, nil
	}
	return p.ResolveAndCheck(addr, egressLookupIP)
}

// allowSource 判断来源地址是否命中隧道级来源 IP 白名单（空白名单表示不限制）。
func allowSource(t *file.Tunnel, remoteAddr string) bool {
	if t == nil || strings.TrimSpace(t.ProxyIPWhitelist) == "" {
		return true
	}
	return proxyauth.AllowSourceIP(t.ProxyIPWhitelist, remoteAddr)
}

// drainConn 读掉对端已经发送的字节（带超时与上限），再由调用方回复并关闭连接。
// 直接 close 时若接收缓冲区还有未读数据，Windows 会发 RST，对端可能收不到已经写出的拒绝应答。
func drainConn(c net.Conn, wait time.Duration) {
	if c == nil {
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 1024)
	for i := 0; i < 8; i++ {
		if _, err := c.Read(buf); err != nil {
			break
		}
	}
	_ = c.SetReadDeadline(time.Time{})
}

// parseProxyBasicAuth 解析 HTTP 代理的 Proxy-Authorization: Basic 头。
func parseProxyBasicAuth(r *http.Request) (user, pass string, ok bool) {
	h := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	const prefix = "basic "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// authAccountRequest 通过独立代理账号体系认证 HTTP 代理请求，成功后占用并发槽位。
func (s *TunnelModeServer) authAccountRequest(r *http.Request, c *conn.Conn) (*proxyauth.Session, error) {
	user, pass, ok := parseProxyBasicAuth(r)
	if !ok {
		_, _ = c.Write([]byte(common.ProxyAuthRequiredBytes))
		c.Close()
		return nil, errors.New("缺少代理账号凭证")
	}
	mgr := proxyauthManager()
	if _, err := mgr.Auth(s.task.Id, user, pass); err != nil {
		_, _ = c.Write([]byte(common.ProxyAuthRequiredBytes))
		c.Close()
		return nil, err
	}
	sess, err := mgr.Acquire(s.task.Id, user)
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		c.Close()
		return nil, err
	}
	logs.Info("http proxy account %s authenticated, task id %d, remote %s", user, s.task.Id, c.Conn.RemoteAddr())
	return sess, nil
}
