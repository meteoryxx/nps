package bridge

import (
	"crypto/tls"
	_ "crypto/tls"
	"ehang.io/nps/lib/nps_mux"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/conn"
	"ehang.io/nps/lib/crypt"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/notify"
	"ehang.io/nps/lib/version"
	"ehang.io/nps/server/connection"
	"ehang.io/nps/server/tool"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/logs"
)

var ServerTlsEnable bool = false
var ServerWsEnable bool = false  // WebSocket 桥接开关（ws_bridge_port > 0 时启用）
var ServerWssEnable bool = false // WSS（TLS+WebSocket）桥接开关（wss_bridge_port > 0 时启用）
// ServerMacWhiteListEnable MAC 白名单功能开关（mac_white_list_enable）。
// 关闭时服务端不参与 MAC 流程：既不校验也不回复 MAC 标志帧，
// 握手字节流与引入该特性前完全一致，旧版客户端与新版客户端都能正常连接。
var ServerMacWhiteListEnable bool = false

type Client struct {
	mu        sync.Mutex // 保护 signal/tunnel/Version 等字段的并发读写
	tunnel    *nps_mux.Mux
	signal    *conn.Conn
	file      *nps_mux.Mux
	Version   string
	retryTime atomic.Int32 // it will be add 1 when ping not ok until to 3 will close the client
}

func NewClient(t, f *nps_mux.Mux, s *conn.Conn, vs string) *Client {
	return &Client{
		signal:  s,
		tunnel:  t,
		file:    f,
		Version: vs,
	}
}

type Bridge struct {
	TunnelPort     int //通信隧道端口
	Client         sync.Map
	Register       sync.Map
	tunnelType     string //bridge type kcp or tcp
	OpenTask       chan *file.Tunnel
	CloseTask      chan *file.Tunnel
	CloseClient    chan int
	SecretChan     chan *conn.Secret
	ipVerify       bool
	runList        sync.Map //map[int]interface{}
	disconnectTime int
}

func NewTunnel(tunnelPort int, tunnelType string, ipVerify bool, runList sync.Map, disconnectTime int) *Bridge {
	return &Bridge{
		TunnelPort:     tunnelPort,
		tunnelType:     tunnelType,
		OpenTask:       make(chan *file.Tunnel),
		CloseTask:      make(chan *file.Tunnel),
		CloseClient:    make(chan int),
		SecretChan:     make(chan *conn.Secret),
		ipVerify:       ipVerify,
		runList:        runList,
		disconnectTime: disconnectTime,
	}
}

func (s *Bridge) StartTunnel() error {
	go s.ping()
	if s.tunnelType == "kcp" {
		logs.Info("server start, the bridge type is %s, the bridge port is %d", s.tunnelType, s.TunnelPort)
		return conn.NewKcpListenerAndProcess(beego.AppConfig.String("bridge_ip")+":"+beego.AppConfig.String("bridge_port"), func(c net.Conn) {
			s.cliProcess(conn.NewConn(c))
		})
	} else {

		go func() {
			listener, err := connection.GetBridgeListener(s.tunnelType)
			if err != nil {
				logs.Error(err)
				os.Exit(0)
				return
			}
			conn.Accept(listener, func(c net.Conn) {
				s.cliProcess(conn.NewConn(c))
			})
		}()

		// tls
		if ServerTlsEnable {
			go func() {
				// 监听TLS 端口
				tlsBridgePort := beego.AppConfig.DefaultInt("tls_bridge_port", 8025)

				logs.Info("tls server start, the bridge type is %s, the tls bridge port is %d", "tcp", tlsBridgePort)
				tlsListener, tlsErr := net.ListenTCP("tcp", &net.TCPAddr{net.ParseIP(beego.AppConfig.String("bridge_ip")), tlsBridgePort, ""})
				if tlsErr != nil {
					logs.Error(tlsErr)
					os.Exit(0)
					return
				}
				conn.Accept(tlsListener, func(c net.Conn) {
					s.cliProcess(conn.NewConn(tls.Server(c, &tls.Config{Certificates: []tls.Certificate{crypt.GetCert()}})))
				})
			}()
		}

		// websocket 桥接：与 TCP 桥接协议一致，仅传输层为 WS；旧客户端走 TCP 不受影响
		if ServerWsEnable {
			go func() {
				wsBridgePort := beego.AppConfig.DefaultInt("ws_bridge_port", 8026)
				logs.Info("websocket server start, the bridge type is %s, the ws bridge port is %d", "tcp", wsBridgePort)
				tcpListener, wsErr := net.ListenTCP("tcp", &net.TCPAddr{net.ParseIP(beego.AppConfig.String("bridge_ip")), wsBridgePort, ""})
				if wsErr != nil {
					logs.Error(wsErr)
					return
				}
				wsListener := conn.NewWSListener(tcpListener)
				conn.Accept(wsListener, func(c net.Conn) {
					s.cliProcess(conn.NewConn(c))
				})
			}()
		}

		// wss 桥接：TLS+WebSocket，证书复用 TLS 桥接证书
		if ServerWssEnable {
			go func() {
				wssBridgePort := beego.AppConfig.DefaultInt("wss_bridge_port", 8027)
				logs.Info("wss server start, the bridge type is %s, the wss bridge port is %d", "tcp", wssBridgePort)
				tcpListener, wssErr := net.ListenTCP("tcp", &net.TCPAddr{net.ParseIP(beego.AppConfig.String("bridge_ip")), wssBridgePort, ""})
				if wssErr != nil {
					logs.Error(wssErr)
					return
				}
				wssListener := conn.NewWSSListener(tcpListener, crypt.GetCert())
				conn.Accept(wssListener, func(c net.Conn) {
					s.cliProcess(conn.NewConn(c))
				})
			}()
		}
	}
	return nil
}

// requestClientLocalAddr asks the client for private/LAN IPs on the main signal conn.
// New clients reply with WriteLenContent; old clients ignore the flag and we time out.
func (s *Bridge) requestClientLocalAddr(id int, c *conn.Conn) {
	if c == nil || c.Conn == nil {
		return
	}
	if _, err := c.Write([]byte(common.REPORT_LOCAL_IP)); err != nil {
		return
	}
	_ = c.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer func() {
		// clear deadline so health / later reads are not affected
		_ = c.Conn.SetReadDeadline(time.Time{})
	}()
	b, err := c.GetShortLenContent()
	if err != nil {
		logs.Trace("clientId %d did not report local addr (old client or timeout): %v", id, err)
		return
	}
	localAddr := strings.TrimSpace(string(b))
	if localAddr == "" {
		return
	}
	if client, err := file.GetDb().GetClient(id); err == nil {
		client.Lock()
		client.LocalAddr = localAddr
		client.Unlock()
		logs.Info("clientId %d local addr: %s", id, localAddr)
	}
}

// get health information form client
func (s *Bridge) GetHealthFromClient(id int, c *conn.Conn) {
	for {
		if info, status, err := c.GetHealthInfo(); err != nil {
			break
		} else if !status { //the status is true , return target to the targetArr
			file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
				v := value.(*file.Tunnel)
				if v.Client.Id == id && v.Mode == "tcp" && strings.Contains(v.Target.TargetStr, info) {
					v.Lock()
					if v.Target.TargetArr == nil || (len(v.Target.TargetArr) == 0 && len(v.HealthRemoveArr) == 0) {
						v.Target.TargetArr = common.TrimArr(strings.Split(v.Target.TargetStr, "\n"))
					}
					v.Target.TargetArr = common.RemoveArrVal(v.Target.TargetArr, info)
					if v.HealthRemoveArr == nil {
						v.HealthRemoveArr = make([]string, 0)
					}
					v.HealthRemoveArr = append(v.HealthRemoveArr, info)
					v.Unlock()
				}
				return true
			})
			file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
				v := value.(*file.Host)
				if v.Client.Id == id && strings.Contains(v.Target.TargetStr, info) {
					v.Lock()
					if v.Target.TargetArr == nil || (len(v.Target.TargetArr) == 0 && len(v.HealthRemoveArr) == 0) {
						v.Target.TargetArr = common.TrimArr(strings.Split(v.Target.TargetStr, "\n"))
					}
					v.Target.TargetArr = common.RemoveArrVal(v.Target.TargetArr, info)
					if v.HealthRemoveArr == nil {
						v.HealthRemoveArr = make([]string, 0)
					}
					v.HealthRemoveArr = append(v.HealthRemoveArr, info)
					v.Unlock()
				}
				return true
			})
		} else { //the status is false,remove target from the targetArr
			file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
				v := value.(*file.Tunnel)
				if v.Client.Id == id && v.Mode == "tcp" && common.IsArrContains(v.HealthRemoveArr, info) && !common.IsArrContains(v.Target.TargetArr, info) {
					v.Lock()
					v.Target.TargetArr = append(v.Target.TargetArr, info)
					v.HealthRemoveArr = common.RemoveArrVal(v.HealthRemoveArr, info)
					v.Unlock()
				}
				return true
			})

			file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
				v := value.(*file.Host)
				if v.Client.Id == id && common.IsArrContains(v.HealthRemoveArr, info) && !common.IsArrContains(v.Target.TargetArr, info) {
					v.Lock()
					v.Target.TargetArr = append(v.Target.TargetArr, info)
					v.HealthRemoveArr = common.RemoveArrVal(v.HealthRemoveArr, info)
					v.Unlock()
				}
				return true
			})
		}
	}
	s.DelClient(id)
}

// 验证失败，返回错误验证flag，并且关闭连接
func (s *Bridge) verifyError(c *conn.Conn) {
	c.Write([]byte(common.VERIFY_EER))
	c.Close()
}

func (s *Bridge) verifySuccess(c *conn.Conn) {
	c.Write([]byte(common.VERIFY_SUCCESS))
}

func (s *Bridge) cliProcess(c *conn.Conn) {
	// 握手 10s 超时：扫描/半开连接不会一直占着 goroutine；成功后清掉
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))

	//read test flag
	if _, err := c.GetShortContent(3); err != nil {
		logs.Info("The client %s connect error", c.Conn.RemoteAddr(), err.Error())
		c.Close()
		return
	}
	//version check（版本不匹配仍兼容放行；读失败则断开）
	if _, err := c.GetShortLenContent(); err != nil {
		c.Close()
		return
	}
	//version get
	var vs []byte
	var err error
	if vs, err = c.GetShortLenContent(); err != nil {
		logs.Info("get client %s version error", err.Error())
		c.Close()
		return
	}
	//write server version to client
	c.Write([]byte(crypt.Md5(version.GetVersion())))
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var buf []byte
	//get vKey from client
	if buf, err = c.GetShortContent(32); err != nil {
		c.Close()
		return
	}
	//verify
	id, err := file.GetDb().GetIdByVerifyKey(string(buf), c.Conn.RemoteAddr().String())
	if err != nil {
		logs.Info("Current client connection validation error, close this client:", c.Conn.RemoteAddr())
		s.verifyError(c)
		return
	} else {
		//MAC 白名单开关开启时，用「需要上报 MAC」的标志取代原本的 VERIFY_SUCCESS。
		//二者长度相同（均为4字节）且互斥，绝不在流中追加额外字节。
		//旧版客户端只判断「是否等于 VERIFY_EER」，收到 macq 同样认为验证通过，
		//且不会上报 MAC，因此可与旧版客户端正常协作。
		if ServerMacWhiteListEnable {
			c.Write([]byte(common.VERIFY_MAC_REQ))
		} else {
			s.verifySuccess(c)
		}
	}
	//读取连接类型标志。
	//
	//注意：无论 MAC 白名单开关是否开启，这里都必须能识别并跳过 NEW_MAC 帧。
	//原因是新版客户端会在 connType 之前发送 MAC 上报帧，若服务端在开关关闭时
	//把该帧当成 connType 处理，会导致连接类型错乱（连接直接失效）。
	//
	//开关关闭时的行为：识别并跳过 MAC 帧，但不做任何校验、不回复任何判定帧，
	//对旧版客户端（不发送 MAC 帧）字节流完全不变。
	//
	//开关开启时的行为：识别 MAC 帧并校验，同时必须回复一个判定帧，
	//否则客户端会一直等待服务端回应。
	var (
		flag      string
		clientMac string
		macSeen   bool
	)
	for {
		f, m, err := c.ReadFlagOrMac()
		if err != nil {
			logs.Warn("read client flag error:", err)
			c.Close()
			return
		}
		if f == common.NEW_MAC {
			clientMac = m
			macSeen = true
			continue
		}
		flag = f
		break
	}
	//只有客户端确实上报了 MAC 帧才需要回复判定帧。
	//老客户端不会上报 MAC，此时不回复任何标志，保持原有协议流不变。
	if macSeen {
		if !s.checkMacWhiteList(c, id, string(vs), clientMac) {
			return
		}
	}
	// 握手完成，交给 typeDeal 做长连接
	_ = c.SetReadDeadline(time.Time{})
	s.typeDeal(flag, c, id, string(vs))
	return
}

// checkMacWhiteList 处理客户端 MAC 白名单：命中白名单即无条件放行；
// 未命中的设备不拒绝，按正常流程继续。
//
// 仅在客户端上报了 MAC 帧时才会被调用（见 cliProcess）。
// 客户端主动上报了MAC时（即 mac 非空），服务端会回一个明确的结果标志；
// 老客户端未上报MAC则不回复任何标志，保持原有协议流不变。
//
// 注意：即使 MAC 白名单开关关闭，本方法也必须回复一个 VERIFY_MAC_OK，
// 因为客户端已经发送了 MAC 帧并正在等待服务端回应；若服务端不回，
// 客户端会一直阻塞在读取判定帧上。
func (s *Bridge) checkMacWhiteList(c *conn.Conn, id int, clientVersion string, mac string) bool {
	//记录客户端上报的MAC，便于后台展示（无论是否启用白名单都记录）
	if client, err := file.GetDb().GetClient(id); err == nil {
		client.Lock()
		client.MacAddress = mac
		client.Unlock()
	}
	if !ServerMacWhiteListEnable {
		//开关关闭：不做校验，直接放行，但仍需回复判定帧维持协议对称
		c.Write([]byte(common.VERIFY_MAC_OK))
		return true
	}
	macList := s.getMacWhiteList(id)
	if len(macList) == 0 {
		//未配置MAC白名单，无需校验，直接放行
		c.Write([]byte(common.VERIFY_MAC_OK))
		return true
	}
	if !supportMacReport(clientVersion) {
		logs.Warn("clientId %d 版本 %s 不支持MAC上报，已配置MAC白名单但本次跳过校验", id, clientVersion)
		c.Write([]byte(common.VERIFY_MAC_OK))
		return true
	}
	if common.IsMacInList(mac, macList) {
		logs.Info("clientId %d MAC地址[%s]命中白名单，无条件放行", id, mac)
		c.Write([]byte(common.VERIFY_MAC_OK))
		return true
	}
	// 白名单是「命中即无条件通过」：未命中的设备不拒绝，按正常流程继续
	logs.Info("clientId %d MAC地址[%s]未在白名单内，按正常流程放行", id, mac)
	c.Write([]byte(common.VERIFY_MAC_OK))
	return true
}

func (s *Bridge) DelClient(id int) {
	if v, ok := s.Client.Load(id); ok {
		cl := v.(*Client)
		cl.mu.Lock()
		signalToClose := cl.signal
		cl.signal = nil
		cl.mu.Unlock()
		if signalToClose != nil {
			signalToClose.Close()
		}
		s.Client.Delete(id)
		if file.GetDb().IsPubClient(id) {
			return
		}
		if c, err := file.GetDb().GetClient(id); err == nil {
			notify.GetManager().ClientOffline(c.Id, c.Remark)
			s.CloseClient <- c.Id
		}
	}
}

// autoWhitelistRemark 生成自动加入全局白名单时的备注。
func autoWhitelistRemark(id int, remark string) string {
	r := "客户端#" + strconv.Itoa(id)
	if remark != "" {
		r += " " + remark
	}
	return r + " 自动加入"
}

// WhitelistOnlineClientIps 在开启「客户端 IP 自动加入白名单」后，
// 把当前在线客户端的来源 IP 补加入全局 IP 白名单，返回本次新增的 IP。
func (s *Bridge) WhitelistOnlineClientIps() []string {
	if s == nil {
		return nil
	}
	if g := file.GetDb().GetGlobal(); g == nil || !g.AutoWhitelistClientIP {
		return nil
	}
	var added []string
	s.Client.Range(func(key, value interface{}) bool {
		id, ok := key.(int)
		if !ok {
			return true
		}
		cl, err := file.GetDb().GetClient(id)
		if err != nil || cl == nil {
			return true
		}
		cl.RLock()
		ip := strings.TrimSpace(cl.Addr)
		remark := strings.TrimSpace(cl.Remark)
		cl.RUnlock()
		if ip == "" {
			return true
		}
		if file.GetDb().AddGlobalWhiteIp(ip, autoWhitelistRemark(id, remark)) {
			added = append(added, ip)
		}
		return true
	})
	return added
}

// getMacWhiteList 汇总生效的 MAC 白名单：客户端级白名单 + 全局白名单。
// 两者是「或」关系，命中任一即放行。
func (s *Bridge) getMacWhiteList(id int) []string {
	var list []string
	if client, err := file.GetDb().GetClient(id); err == nil {
		client.RLock()
		list = append(list, client.MacList.Values()...)
		client.RUnlock()
	}
	if global := file.GetDb().GetGlobal(); global != nil {
		list = append(list, global.MacList.Values()...)
	}
	return list
}

// supportMacReport 判断客户端版本是否支持上报MAC地址。
//
// 现在 MAC 上报已改为「服务端下发 macq 请求 → 客户端响应」的协商式协议，
// 客户端是否上报由协议本身决定，无需再依赖版本号判断。
// 这里保留版本判断作为二次防线：万一收到非预期版本的 MAC 帧，予以放行而非拒绝，
// 避免因版本识别失误把正常客户端挡在门外。
func supportMacReport(clientVersion string) bool {
	if clientVersion == "" {
		return false
	}
	return compareVersion(clientVersion, version.MacReportVersion) >= 0
}

// compareVersion 比较两个语义化版本号，返回 -1/0/1
func compareVersion(a, b string) int {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}

// use different
func (s *Bridge) typeDeal(typeVal string, c *conn.Conn, id int, vs string) {
	isPub := file.GetDb().IsPubClient(id)
	switch typeVal {
	case common.WORK_MAIN:
		if isPub {
			c.Close()
			return
		}
		tcpConn, ok := c.Conn.(*net.TCPConn)
		if ok {
			// add tcp keep alive option for signal connection
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(5 * time.Second)
		}
		//the vKey connect by another ,close the client of before
		if v, ok := s.Client.LoadOrStore(id, NewClient(nil, nil, c, vs)); ok {
			cl := v.(*Client)
			cl.mu.Lock()
			oldSignal := cl.signal
			cl.signal = c
			cl.Version = vs
			cl.mu.Unlock()
			cl.retryTime.Store(0)
			if oldSignal != nil {
				oldSignal.WriteClose()
			}
		}
		// Request private/LAN IPs from client. Old clients ignore the flag; short timeout keeps compatibility.
		s.requestClientLocalAddr(id, c)
		go s.GetHealthFromClient(id, c)
		logs.Info("clientId %d connection succeeded, address:%s ", id, c.Conn.RemoteAddr())
		remark := ""
		if cl, err := file.GetDb().GetClient(id); err == nil && cl != nil {
			remark = cl.Remark
		}
		notify.GetManager().ClientOnline(id, remark, c.Conn.RemoteAddr().String())
		// 开启「客户端 IP 自动加入白名单」后，上线即把客户端来源 IP 写入全局 IP 白名单（已存在则跳过）
		if g := file.GetDb().GetGlobal(); g != nil && g.AutoWhitelistClientIP {
			if ip := common.GetIpByAddr(c.Conn.RemoteAddr().String()); ip != "" {
				if file.GetDb().AddGlobalWhiteIp(ip, autoWhitelistRemark(id, remark)) {
					logs.Info("clientId %d IP %s 已自动加入全局 IP 白名单", id, ip)
				}
			}
		}
	case common.WORK_CHAN:
		muxConn := nps_mux.NewMux(c.Conn, s.tunnelType, s.disconnectTime)
		if v, ok := s.Client.LoadOrStore(id, NewClient(muxConn, nil, nil, vs)); ok {
			cl := v.(*Client)
			cl.mu.Lock()
			oldTunnel := cl.tunnel
			cl.tunnel = muxConn
			cl.mu.Unlock()
			if oldTunnel != nil {
				oldTunnel.Close()
			}
		}
	case common.WORK_CONFIG:
		client, err := file.GetDb().GetClient(id)
		if err != nil || (!isPub && !client.ConfigConnAllow) {
			c.Close()
			return
		}
		binary.Write(c, binary.LittleEndian, isPub)
		go s.getConfig(c, isPub, client)
	case common.WORK_REGISTER:
		go s.register(c)
	case common.WORK_SECRET:
		if b, err := c.GetShortContent(32); err == nil {
			s.SecretChan <- conn.NewSecret(string(b), c)
		} else {
			logs.Error("secret error, failed to match the key successfully")
		}
	case common.WORK_FILE:
		muxConn := nps_mux.NewMux(c.Conn, s.tunnelType, s.disconnectTime)
		if v, ok := s.Client.LoadOrStore(id, NewClient(nil, muxConn, nil, vs)); ok {
			cl := v.(*Client)
			cl.mu.Lock()
			oldFile := cl.file
			cl.file = muxConn
			cl.mu.Unlock()
			if oldFile != nil {
				oldFile.Close()
			}
		}
	case common.WORK_P2P:
		//read md5 secret
		if b, err := c.GetShortContent(32); err != nil {
			logs.Error("p2p error,", err.Error())
		} else if t := file.GetDb().GetTaskByMd5Password(string(b)); t == nil {
			logs.Error("p2p error, failed to match the key successfully")
		} else {
			if v, ok := s.Client.Load(t.Client.Id); !ok {
				return
			} else {
				cl := v.(*Client)
				cl.mu.Lock()
				sig := cl.signal
				cl.mu.Unlock()
				if sig == nil {
					return
				}
				//向密钥对应的客户端发送与服务端udp建立连接信息，地址，密钥
				sig.Write([]byte(common.NEW_UDP_CONN))
				svrAddr := p2pAddr(c.Conn)
				if svrAddr == "" {
					logs.Error("p2p is not available: please set p2p_ip and p2p_port in nps.conf")
				}
				sig.WriteLenContent([]byte(svrAddr))
				sig.WriteLenContent(b)
				//向该请求者发送建立连接请求,服务器地址
				c.WriteLenContent([]byte(svrAddr))
			}
		}
	}
	c.SetAlive(s.tunnelType)
	return
}

// p2pAddr 返回客户端应当使用的 p2p UDP 服务地址。
// 未配置 p2p_ip（或配置为 0.0.0.0 / ::）时，使用客户端实际连接到的本地地址，
// 避免客户端拿到 0.0.0.0 或空地址导致 P2P 完全不可用（#126、#344）。
func p2pAddr(c net.Conn) string {
	port := strings.TrimSpace(beego.AppConfig.String("p2p_port"))
	if port == "" || port == "0" {
		return ""
	}
	ip := strings.TrimSpace(beego.AppConfig.String("p2p_ip"))
	switch ip {
	case "", "0.0.0.0", "::", "[::]":
		if c == nil || c.LocalAddr() == nil {
			return ""
		}
		ip = common.GetIpByAddr(c.LocalAddr().String())
	}
	if ip == "" {
		return ""
	}
	return net.JoinHostPort(ip, port)
}

// register ip
func (s *Bridge) register(c *conn.Conn) {
	var hour int32
	if err := binary.Read(c, binary.LittleEndian, &hour); err == nil {
		s.Register.Store(common.GetIpByAddr(c.Conn.RemoteAddr().String()), time.Now().Add(time.Hour*time.Duration(hour)))
	}
}

func (s *Bridge) SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (target net.Conn, err error) {
	//if the proxy type is local
	if link.LocalProxy {
		target, err = net.Dial("tcp", link.Host)
		return
	}
	if v, ok := s.Client.Load(clientId); ok {
		//If ip is restricted to do ip verification
		if s.ipVerify {
			ip := common.GetIpByAddr(link.RemoteAddr)
			if v, ok := s.Register.Load(ip); !ok {
				return nil, errors.New(fmt.Sprintf("The ip %s is not in the validation list", ip))
			} else {
				if !v.(time.Time).After(time.Now()) {
					return nil, errors.New(fmt.Sprintf("The validity of the ip %s has expired", ip))
				}
			}
		}
		var tunnel *nps_mux.Mux
		cl := v.(*Client)
		cl.mu.Lock()
		if t != nil && t.Mode == "file" {
			tunnel = cl.file
		} else {
			tunnel = cl.tunnel
		}
		cl.mu.Unlock()
		if tunnel == nil {
			err = errors.New("the client connect error")
			return
		}
		if target, err = tunnel.NewConn(); err != nil {
			return
		}
		if t != nil && t.Mode == "file" {
			//TODO if t.mode is file ,not use crypt or compress
			link.Crypt = false
			link.Compress = false
			return
		}
		if _, err = conn.NewConn(target).SendInfo(link, ""); err != nil {
			logs.Info("new connect error ,the target %s refuse to connect", link.Host)
			return
		}
	} else {
		err = errors.New(fmt.Sprintf("the client %d is not connect", clientId))
	}
	return
}

func (s *Bridge) ping() {
	ticker := time.NewTicker(time.Second * 5)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			arr := make([]int, 0)
			s.Client.Range(func(key, value interface{}) bool {
				v := value.(*Client)
				v.mu.Lock()
				tunnel := v.tunnel
				signal := v.signal
				if tunnel == nil || signal == nil {
					v.mu.Unlock()
					if v.retryTime.Add(1) >= 3 {
						arr = append(arr, key.(int))
					}
					return true
				}
				isClose := tunnel.IsClose()
				v.mu.Unlock()
				if isClose {
					arr = append(arr, key.(int))
				}
				return true
			})
			for _, v := range arr {
				logs.Info("the client %d closed", v)
				s.DelClient(v)
			}
		}
	}
}

// get config and add task from client config
func (s *Bridge) getConfig(c *conn.Conn, isPub bool, client *file.Client) {
	var fail bool
loop:
	for {
		flag, err := c.ReadFlag()
		if err != nil {
			break
		}
		switch flag {
		case common.WORK_STATUS:
			if b, err := c.GetShortContent(32); err != nil {
				break loop
			} else {
				var str string
				id, err := file.GetDb().GetClientIdByVkey(string(b))
				if err != nil {
					break loop
				}
				file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
					v := value.(*file.Host)
					if v.Client.Id == id {
						str += v.Remark + common.CONN_DATA_SEQ
					}
					return true
				})
				file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
					v := value.(*file.Tunnel)
					//if _, ok := s.runList[v.Id]; ok && v.Client.Id == id {
					if _, ok := s.runList.Load(v.Id); ok && v.Client.Id == id {
						str += v.Remark + common.CONN_DATA_SEQ
					}
					return true
				})
				binary.Write(c, binary.LittleEndian, int32(len([]byte(str))))
				binary.Write(c, binary.LittleEndian, []byte(str))
			}
		case common.NEW_CONF:
			var err error
			if client, err = c.GetConfigInfo(); err != nil {
				fail = true
				c.WriteAddFail()
				break loop
			} else {
				if err = file.GetDb().NewClient(client); err != nil {
					fail = true
					c.WriteAddFail()
					break loop
				}
				c.WriteAddOk()
				c.Write([]byte(client.VerifyKey))
				s.Client.Store(client.Id, NewClient(nil, nil, nil, ""))
			}
		case common.NEW_HOST:
			h, err := c.GetHostInfo()
			if err != nil {
				fail = true
				c.WriteAddFail()
				break loop
			}
			h.Client = client
			if h.Location == "" {
				h.Location = "/"
			}
			if !client.HasHost(h) {
				if file.GetDb().IsHostExist(h) {
					fail = true
					c.WriteAddFail()
					break loop
				} else {
					file.GetDb().NewHost(h)
					c.WriteAddOk()
				}
			} else {
				c.WriteAddOk()
			}
		case common.NEW_TASK:
			if t, err := c.GetTaskInfo(); err != nil {
				fail = true
				c.WriteAddFail()
				break loop
			} else {
				ports := common.GetPorts(t.Ports)
				targets := common.GetPorts(t.Target.TargetStr)
				if len(ports) > 1 && (t.Mode == "tcp" || t.Mode == "udp") && (len(ports) != len(targets)) {
					fail = true
					c.WriteAddFail()
					break loop
				} else if t.Mode == "secret" || t.Mode == "p2p" {
					ports = append(ports, 0)
				}
				if len(ports) == 0 {
					fail = true
					c.WriteAddFail()
					break loop
				}
				for i := 0; i < len(ports); i++ {
					tl := new(file.Tunnel)
					tl.Mode = t.Mode
					tl.Port = ports[i]
					tl.ServerIp = t.ServerIp
					if len(ports) == 1 {
						tl.Target = t.Target
						tl.Remark = t.Remark
					} else {
						tl.Remark = t.Remark + "_" + strconv.Itoa(tl.Port)
						tl.Target = new(file.Target)
						if t.TargetAddr != "" {
							tl.Target.TargetStr = t.TargetAddr + ":" + strconv.Itoa(targets[i])
						} else {
							tl.Target.TargetStr = strconv.Itoa(targets[i])
						}
					}
					tl.Status = true
					tl.Flow = new(file.Flow)
					tl.NoStore = true
					tl.Client = client
					tl.Password = t.Password
					tl.LocalPath = t.LocalPath
					tl.StripPre = t.StripPre
					tl.MultiAccount = t.MultiAccount
					if !client.HasTunnel(tl) {
						if err := file.GetDb().NewTask(tl); err != nil {
							logs.Notice("Add task error ", err.Error())
							fail = true
							c.WriteAddFail()
							break loop
						}
						if b := tool.TestServerPort(tl.Port, tl.Mode); !b && t.Mode != "secret" && t.Mode != "p2p" {
							fail = true
							c.WriteAddFail()
							break loop
						} else {
							s.OpenTask <- tl
						}
					}
					c.WriteAddOk()
				}
			}
		}
	}
	if fail && client != nil {
		s.DelClient(client.Id)
	}
	c.Close()
}
