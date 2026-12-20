package proxy

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ehang.io/nps/bridge"
	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/conn"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/proxyauth"
	"ehang.io/nps/server/connection"
	"ehang.io/nps/web"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/logs"
)

type TunnelModeServer struct {
	BaseServer
	process  process
	listener net.Listener
}

// tcp|http|host
func NewTunnelModeServer(process process, bridge NetBridge, task *file.Tunnel) *TunnelModeServer {
	s := new(TunnelModeServer)
	s.bridge = bridge
	s.process = process
	s.task = task
	return s
}

// 开始
func (s *TunnelModeServer) Start() error {
	return conn.NewTcpListenerAndProcess(s.task.ServerIp+":"+strconv.Itoa(s.task.Port), func(c net.Conn) {
		if err := s.CheckFlowAndConnNum(s.task.Client); err != nil {
			logs.Warn("client id %d, task id %d,error %s, when tcp connection", s.task.Client.Id, s.task.Id, err.Error())
			c.Close()
			return
		}
		logs.Trace("new tcp connection,local port %d,client %d,remote address %s", s.task.Port, s.task.Client.Id, c.RemoteAddr())
		s.process(conn.NewConn(c), s)
		s.task.Client.AddConn()
	}, &s.listener)
}

// close
func (s *TunnelModeServer) Close() error {
	return s.listener.Close()
}

// web管理方式
type WebServer struct {
	BaseServer
}

// 开始
func (s *WebServer) Start() error {
	p, _ := beego.AppConfig.Int("web_port")
	if p == 0 {
		stop := make(chan struct{})
		<-stop
	}
	beego.BConfig.WebConfig.Session.SessionOn = true
	// Serve management UI from embedded assets only (no disk web/ directory).
	web.InitBeegoAssets()
	err := errors.New("Web management startup failure ")
	var l net.Listener
	if l, err = connection.GetWebManagerListener(); err == nil {
		beego.InitBeforeHTTPRun()
		if beego.AppConfig.String("web_open_ssl") == "true" {
			keyPath := beego.AppConfig.String("web_key_file")
			certPath := beego.AppConfig.String("web_cert_file")
			// Resolve relative paths against the nps run path instead of the
			// process working directory. Otherwise the web panel fails to start
			// when nps runs from another directory (e.g. as a system service).
			if !filepath.IsAbs(certPath) {
				certPath = filepath.Join(common.GetRunPath(), certPath)
			}
			if !filepath.IsAbs(keyPath) {
				keyPath = filepath.Join(common.GetRunPath(), keyPath)
			}
			err = http.ServeTLS(l, beego.BeeApp.Handlers, certPath, keyPath)
		} else {
			err = http.Serve(l, beego.BeeApp.Handlers)
		}
	} else {
		logs.Error(err)
	}
	return err
}

func (s *WebServer) Close() error {
	return nil
}

// new
func NewWebServer(bridge *bridge.Bridge) *WebServer {
	s := new(WebServer)
	s.bridge = bridge
	return s
}

type process func(c *conn.Conn, s *TunnelModeServer) error

// tcp proxy
func ProcessTunnel(c *conn.Conn, s *TunnelModeServer) error {
	// 优先检查访问地址是否在全局白名单内，如果在白名单内则跳过所有验证
	if IsGlobalWhiteIp(c.RemoteAddr().String()) {
		// 白名单内的IP直接通过，不需要任何验证
		targetAddr, err := s.task.Target.GetRandomTarget()
		if err != nil {
			c.Close()
			logs.Warn("tcp port %d ,client id %d,task id %d connect error %s (whitelisted)", s.task.Port, s.task.Client.Id, s.task.Id, err.Error())
			return err
		}
		return s.DealClient(c, s.task.Client, targetAddr, nil, common.CONN_TCP, nil, s.task.Client.Flow, s.task.Target.LocalProxy, s.task, nil)
	}

	// 全局密码认证检查 (如果隧道未设置 Bypass)
	if !s.task.BypassGlobalPassword && CheckGlobalPasswordAuth(c.RemoteAddr().String()) {
		logs.Warn("Global password authentication required for TCP tunnel (TaskID: %d) from %s, closing.", s.task.Id, c.RemoteAddr().String())
		c.Close()
		return errors.New("global password authentication required")
	}

	targetAddr, err := s.task.Target.GetRandomTarget()
	if err != nil {
		c.Close()
		logs.Warn("tcp port %d ,client id %d,task id %d connect error %s", s.task.Port, s.task.Client.Id, s.task.Id, err.Error())
		return err
	}

	// 隧道级目标 ACL 检查（DestAclMode=0 时始终允许，向后兼容）
	if !s.task.AllowsDestination(targetAddr) {
		logs.Warn("tcp tunnel target %s denied by dest acl, client id %d, task id %d", targetAddr, s.task.Client.Id, s.task.Id)
		c.Close()
		return errors.New("destination denied by dest acl")
	}

	return s.DealClient(c, s.task.Client, targetAddr, nil, common.CONN_TCP, nil, s.task.Client.Flow, s.task.Target.LocalProxy, s.task, nil)
}

// http proxy
func ProcessHttp(c *conn.Conn, s *TunnelModeServer) error {
	// 隧道级来源 IP 白名单（空白名单表示不限制），优先于全局白名单与账号认证
	if !allowSource(s.task, c.RemoteAddr().String()) {
		logs.Warn("http proxy connection from %s denied by proxy ip whitelist, task id %d", c.RemoteAddr(), s.task.Id)
		drainConn(c.Conn, 300*time.Millisecond)
		_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		c.Close()
		return errors.New("source ip denied by proxy ip whitelist")
	}

	// rewriteAbsURI 将请求行中的绝对 URI（GET http://host/path）改写为
	// origin-form（GET /path），符合 RFC 7230 代理行为，否则上游服务器会 404
	rewriteAbsURI := func(rb []byte) []byte {
		lines := strings.SplitN(string(rb), "\r\n", 2)
		if len(lines) != 2 {
			return rb
		}
		parts := strings.Split(lines[0], " ")
		if len(parts) >= 2 && strings.HasPrefix(parts[1], "http://") || (len(parts) >= 2 && strings.HasPrefix(parts[1], "https://")) {
			if u, err := url.Parse(parts[1]); err == nil {
				parts[1] = u.RequestURI()
				lines[0] = strings.Join(parts, " ")
				return []byte(strings.Join(lines, "\r\n"))
			}
		}
		return rb
	}

	// 优先检查访问地址是否在全局白名单内，如果在白名单内则跳过所有验证
	// 全局白名单 IP 原本跳过所有验证；需要账号认证的隧道不再跳过（防止绕过强制认证）
	if IsGlobalWhiteIp(c.RemoteAddr().String()) && !requireAccountAuth(s.task) {
		_, addr, rb, err, r := c.GetHost()
		if err != nil {
			c.Close()
			logs.Info(err)
			return err
		}
		if r.Method == "CONNECT" {
			c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			rb = nil
		}
		if rb != nil {
			rb = rewriteAbsURI(rb)
		}
		// 隧道级目标 ACL 对白名单 IP 同样生效（ACL 是隧道自身属性，与访问者无关）
		if !s.task.AllowsDestination(addr) {
			logs.Warn("http proxy target %s denied by dest acl (white ip), client id %d, task id %d", addr, s.task.Client.Id, s.task.Id)
			c.Close()
			return errors.New("destination denied by dest acl")
		}
		// 白名单IP直接通过，跳过认证
		return s.DealClient(c, s.task.Client, addr, rb, common.CONN_TCP, nil, s.task.Client.Flow, s.task.Target.LocalProxy, nil, nil)
	}

	// 全局密码认证检查 (如果隧道未设置 Bypass)
	// 注意：HTTP 代理模式下，s.task 可能是总的 HTTP 代理任务，而不是具体的 host
	// 因此，检查全局密码通常应该总是执行，除非整个 HTTP 代理服务被标记为 Bypass (目前模型不支持)
	// 这里我们遵循隧道设置
	if !s.task.BypassGlobalPassword && CheckGlobalPasswordAuth(c.RemoteAddr().String()) {
		logs.Warn("Global password authentication required for HTTP proxy (TaskID: %d) from %s, closing.", s.task.Id, c.RemoteAddr().String())
		c.Close()
		return errors.New("global password authentication required")
	}

	_, addr, rb, err, r := c.GetHost()
	if err != nil {
		c.Close()
		logs.Info(err)
		return err
	}
	// 认证：独立代理账号体系优先，其次沿用客户端级用户名密码（必须在回复 CONNECT 200 之前）。
	var sess *proxyauth.Session
	if proxyAccountsExist(s.task) {
		if sess, err = s.authAccountRequest(r, c); err != nil {
			logs.Warn("http proxy account auth failed, task id %d, remote %s: %v", s.task.Id, c.Conn.RemoteAddr(), err)
			return err
		}
	} else if err := s.proxyAuth(r, c, s.task.Client.Cnf.U, s.task.Client.Cnf.P); err != nil {
		logs.Warn("http proxy auth failed, client %d, remote %s: %v", s.task.Client.Id, c.Conn.RemoteAddr(), err)
		return err
	}
	// 服务端出网代理的目标防滥用检查（内网/回环/保留地址与 nps 自身端口）
	// 域名会先解析再校验，dialAddr 才是实际拨号地址
	dialAddr, derr := egressTarget(s.task, addr)
	if derr != nil {
		logs.Warn("http proxy target %s denied by proxy policy, task id %d: %v", addr, s.task.Id, derr)
		_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		if sess != nil {
			sess.Close()
		}
		c.Close()
		return derr
	}
	if sess != nil {
		// 计量连接：统计字节数，并在连接关闭时释放并发槽位
		c.Conn = sess.Wrap(c.Conn)
		if len(rb) > 0 {
			sess.AddFlow(int64(len(rb)), 0)
		}
		sess.RecordTarget(addr)
	}
	if r.Method == "CONNECT" {
		if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
			c.Close()
			return err
		}
		rb = nil
	}
	if rb != nil {
		rb = rewriteAbsURI(rb)
	}
	// 隧道级目标 ACL 检查（DestAclMode=0 时始终允许，向后兼容）
	if !s.task.AllowsDestination(addr) {
		logs.Warn("http proxy target %s denied by dest acl, client id %d, task id %d", addr, s.task.Client.Id, s.task.Id)
		c.Close()
		return errors.New("destination denied by dest acl")
	}
	logs.Info("http proxy request, method %s, host %s, client %d, remote %s", r.Method, addr, s.task.Client.Id, c.Conn.RemoteAddr())
	return s.DealClient(c, s.task.Client, dialAddr, rb, common.CONN_TCP, nil, s.task.Client.Flow, s.task.Target.LocalProxy, nil, nil)
}
