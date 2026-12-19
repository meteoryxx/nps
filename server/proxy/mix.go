package proxy

import (
	"io"
	"net"
	"strconv"
	"time"

	"ehang.io/nps/lib/conn"
	"ehang.io/nps/lib/file"
	"github.com/astaxie/beego/logs"
)

// MixModeServer 混合代理：同一端口同时提供 HTTP 代理与 SOCKS5 代理。
// 通过嗅探连接首字节自动识别协议：
//   - 首字节 0x05 → SOCKS5（SOCKS5 握手以 VER=0x05 开头，HTTP 请求行以 ASCII 方法名开头，天然无歧义）
//   - 其他        → HTTP 代理（含 CONNECT 隧道）
type MixModeServer struct {
	BaseServer
	listener net.Listener
}

func NewMixModeServer(bridge NetBridge, task *file.Tunnel) *MixModeServer {
	s := new(MixModeServer)
	s.bridge = bridge
	s.task = task
	return s
}

// Start 监听并按协议分发
func (s *MixModeServer) Start() error {
	return conn.NewTcpListenerAndProcess(s.task.ServerIp+":"+strconv.Itoa(s.task.Port), func(c net.Conn) {
		if err := s.CheckFlowAndConnNum(s.task.Client); err != nil {
			logs.Warn("client id %d, task id %d, error %s, when mix proxy connection", s.task.Client.Id, s.task.Id, err.Error())
			c.Close()
			return
		}
		logs.Trace("New mix proxy connection, client %d, remote address %s", s.task.Client.Id, c.RemoteAddr())
		s.handleConn(c)
		s.task.Client.AddConn()
	}, &s.listener)
}

func (s *MixModeServer) Close() error {
	return s.listener.Close()
}

func (s *MixModeServer) handleConn(c net.Conn) {
	// 嗅探首字节（设置超时防慢速攻击占用连接）
	head := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(c, head); err != nil {
		logs.Trace("mix proxy peek first byte error from %s: %v", c.RemoteAddr(), err)
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	cc := conn.NewConn(c)
	// 将嗅探到的字节塞回读取缓冲，后续处理透明衔接
	cc.Rb = head

	if head[0] == 0x05 {
		// SOCKS5：复用现有 Sock5ModeServer 处理链
		socks := NewSock5ModeServer(s.bridge, s.task)
		socks.handleConn(cc)
		return
	}
	// HTTP 代理：复用 ProcessHttp 处理链
	tms := NewTunnelModeServer(ProcessHttp, s.bridge, s.task)
	_ = tms.process(cc, tms)
}
