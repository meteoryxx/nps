package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/config"
	"ehang.io/nps/lib/conn"
	"ehang.io/nps/lib/crypt"
	"ehang.io/nps/lib/version"
	"github.com/astaxie/beego/logs"
	"github.com/gorilla/websocket"
	"github.com/xtaci/kcp-go"
	"golang.org/x/net/proxy"
)

var tlsEnable1 = false

func SetTlsEnable(tlsEnable11 bool) {
	tlsEnable1 = tlsEnable11
}

func GetTlsEnable() bool {
	return tlsEnable1
}

func GetTaskStatus(path string) {
	cnf, err := config.NewConfig(path)
	if err != nil {
		log.Fatalln(err)
	}
	c, err := NewConn(cnf.CommonConfig.Tp, cnf.CommonConfig.VKey, cnf.CommonConfig.Server, common.WORK_CONFIG, cnf.CommonConfig.ProxyUrl)
	if err != nil {
		log.Fatalln(err)
	}
	if _, err := c.Write([]byte(common.WORK_STATUS)); err != nil {
		log.Fatalln(err)
	}
	//read now vKey and write to server
	if f, err := common.ReadAllFromFile(filepath.Join(common.GetTmpPath(), "npc_vkey.txt")); err != nil {
		log.Fatalln(err)
	} else if _, err := c.Write([]byte(crypt.Md5(string(f)))); err != nil {
		log.Fatalln(err)
	}
	var isPub bool
	binary.Read(c, binary.LittleEndian, &isPub)
	if l, err := c.GetLen(); err != nil {
		log.Fatalln(err)
	} else if b, err := c.GetShortContent(l); err != nil {
		log.Fatalln(err)
	} else {
		arr := strings.Split(string(b), common.CONN_DATA_SEQ)
		for _, v := range cnf.Hosts {
			if common.InStrArr(arr, v.Remark) {
				log.Println(v.Remark, "ok")
			} else {
				log.Println(v.Remark, "not running")
			}
		}
		for _, v := range cnf.Tasks {
			ports := common.GetPorts(v.Ports)
			if v.Mode == "secret" {
				ports = append(ports, 0)
			}
			for _, vv := range ports {
				var remark string
				if len(ports) > 1 {
					remark = v.Remark + "_" + strconv.Itoa(vv)
				} else {
					remark = v.Remark
				}
				if common.InStrArr(arr, remark) {
					log.Println(remark, "ok")
				} else {
					log.Println(remark, "not running")
				}
			}
		}
	}
	os.Exit(0)
}

var errAdd = errors.New("The server returned an error, which port or host may have been occupied or not allowed to open.")

func StartFromFile(path string) {
	first := true
	cnf, err := config.NewConfig(path)
	if err != nil || cnf.CommonConfig == nil {
		logs.Error("Config file %s loading error %s", path, err.Error())
		os.Exit(0)
	}
	logs.Info("Loading configuration file %s successfully", path)

	SetTlsEnable(cnf.CommonConfig.TlsEnable)
	logs.Info("the version of client is %s, the core version of client is %s,tls enable is %t", version.VERSION, version.GetVersion(), GetTlsEnable())
re:
	if first || cnf.CommonConfig.AutoReconnection {
		if !first {
			logs.Info("Reconnecting...")
			time.Sleep(time.Second * 5)
		}
	} else {
		return
	}
	first = false
	c, err := NewConn(cnf.CommonConfig.Tp, cnf.CommonConfig.VKey, cnf.CommonConfig.Server, common.WORK_CONFIG, cnf.CommonConfig.ProxyUrl)
	if err != nil {
		logs.Error(err)
		goto re
	}
	var isPub bool
	binary.Read(c, binary.LittleEndian, &isPub)

	// get tmp password
	var b []byte
	vkey := cnf.CommonConfig.VKey
	if isPub {
		// send global configuration to server and get status of config setting
		if _, err := c.SendInfo(cnf.CommonConfig.Client, common.NEW_CONF); err != nil {
			logs.Error(err)
			goto re
		}
		if !c.GetAddStatus() {
			logs.Error("the web_user may have been occupied!")
			goto re
		}

		if b, err = c.GetShortContent(16); err != nil {
			logs.Error(err)
			goto re
		}
		vkey = string(b)
	}
	os.WriteFile(filepath.Join(common.GetTmpPath(), "npc_vkey.txt"), []byte(vkey), 0600)

	//send hosts to server
	for _, v := range cnf.Hosts {
		if _, err := c.SendInfo(v, common.NEW_HOST); err != nil {
			logs.Error(err)
			goto re
		}
		if !c.GetAddStatus() {
			logs.Error(errAdd, v.Host)
			goto re
		}
	}

	//send  task to server
	for _, v := range cnf.Tasks {
		if _, err := c.SendInfo(v, common.NEW_TASK); err != nil {
			logs.Error(err)
			goto re
		}
		if !c.GetAddStatus() {
			logs.Error(errAdd, v.Ports, v.Remark)
			goto re
		}
		if v.Mode == "file" {
			//start local file server
			go startLocalFileServer(cnf.CommonConfig, v, vkey)
		}
	}

	//create local server secret or p2p
	for _, v := range cnf.LocalServer {
		go StartLocalServer(v, cnf.CommonConfig)
	}

	c.Close()
	if cnf.CommonConfig.Client.WebUserName == "" || cnf.CommonConfig.Client.WebPassword == "" {
		logs.Notice("web access login username:user password:%s", vkey)
	} else {
		logs.Notice("web access login username:%s password:%s", cnf.CommonConfig.Client.WebUserName, cnf.CommonConfig.Client.WebPassword)
	}
	NewRPClient(cnf.CommonConfig.Server, vkey, cnf.CommonConfig.Tp, cnf.CommonConfig.ProxyUrl, cnf, cnf.CommonConfig.DisconnectTime).Start()
	CloseLocalServer()
	goto re
}

// Create a new connection with the server and verify it
func NewConn(tp string, vkey string, server string, connType string, proxyUrl string) (*conn.Conn, error) {
	var err error
	var connection net.Conn
	var sess *kcp.UDPSession
	if tp == "tcp" {
		if proxyUrl != "" {
			u, er := url.Parse(proxyUrl)
			if er != nil {
				return nil, er
			}
			switch u.Scheme {
			case "socks5":
				n, er := proxy.FromURL(u, nil)
				if er != nil {
					return nil, er
				}
				connection, err = n.Dial("tcp", server)
			default:
				connection, err = NewHttpProxyConn(u, server)
			}
		} else {
			if GetTlsEnable() {
				//tls 流量加密
				conf := &tls.Config{
					InsecureSkipVerify: true,
				}
				connection, err = tls.Dial("tcp", server, conf)
			} else {
				connection, err = net.Dial("tcp", server)
			}

			//header := &proxyproto.Header{
			//	Version:           1,
			//	Command:           proxyproto.PROXY,
			//	TransportProtocol: proxyproto.TCPv4,
			//	SourceAddr: &net.TCPAddr{
			//		IP:   net.ParseIP("10.1.1.1"),
			//		Port: 1000,
			//	},
			//	DestinationAddr: &net.TCPAddr{
			//		IP:   net.ParseIP("20.2.2.2"),
			//		Port: 2000,
			//	},
			//}
			//
			//_, err = header.WriteTo(connection)
			//_, err = io.WriteString(connection, "HELO")
		}
	} else if tp == "ws" || tp == "wss" {
		// WebSocket 传输：服务端需开启 ws_bridge_port / wss_bridge_port
		scheme := "ws"
		if tp == "wss" {
			scheme = "wss"
		}
		timeout := 10 * time.Second
		var wsConn *websocket.Conn
		if tp == "ws" {
			wsConn, _, err = conn.DialWS(scheme+"://"+server, "", timeout)
		} else {
			sni := server
			if i := strings.LastIndex(sni, ":"); i > 0 {
				sni = sni[:i]
			}
			wsConn, _, err = conn.DialWSS(scheme+"://"+server, "", sni, timeout)
		}
		if err != nil {
			return nil, err
		}
		connection = conn.NewWsConn(wsConn)
	} else {
		sess, err = kcp.DialWithOptions(server, nil, 10, 3)
		if err == nil {
			conn.SetUdpSession(sess)
			connection = sess
		}
	}
	if err != nil {
		return nil, err
	}
	connection.SetDeadline(time.Now().Add(time.Second * 10))
	defer connection.SetDeadline(time.Time{})
	c := conn.NewConn(connection)
	if _, err := c.Write([]byte(common.CONN_TEST)); err != nil {
		return nil, err
	}
	if err := c.WriteLenContent([]byte(version.GetVersion())); err != nil {
		return nil, err
	}
	if err := c.WriteLenContent([]byte(version.VERSION)); err != nil {
		return nil, err
	}
	b, err := c.GetShortContent(32)
	if err != nil {
		logs.Error(err)
		return nil, err
	}
	if crypt.Md5(version.GetVersion()) != string(b) {
		//logs.Error("The client does not match the server version. The current core version of the client is", version.GetVersion())
		//return nil, err
	}
	if _, err := c.Write([]byte(common.Getverifyval(vkey))); err != nil {
		return nil, err
	}
	//读取服务端的握手标志。
	//
	//服务端握手成功时只会返回以下二者之一（互斥，长度均为4字节）：
	//   - VERIFY_SUCCESS("sucs")：未启用 MAC 白名单
	//   - VERIFY_MAC_REQ("macq")：已启用 MAC 白名单，要求客户端上报 MAC
	//旧版服务端只认识 sucs，因此新版客户端连接旧版服务端时不会上报 MAC，
	//按原有协议继续工作；旧版客户端收到 macq 时因为不等于 VERIFY_EER("vkey")
	//同样认为验证通过，也不上报 MAC。双向兼容，且流中不会残留多余字节。
	needMacReport := false
	if s, err := c.ReadFlag(); err != nil {
		return nil, err
	} else {
		switch s {
		case common.VERIFY_EER:
			return nil, errors.New(fmt.Sprintf("Validation key %s incorrect", vkey))
		case common.VERIFY_MAC_REQ:
			//服务端要求上报 MAC，继续往下走
			needMacReport = true
		}
	}
	if needMacReport {
		//上报本机MAC地址，供服务端做设备白名单校验。
		//必须在 connType 之前发送：服务端在读取 connType 前会先取走 MAC 帧，
		//这样可避免服务端与客户端之间的时序竞争。
		if err := c.SendMacAddress(common.GetMacAddress()); err != nil {
			logs.Warn("report mac address failed:", err.Error())
		}
	}
	//随后发送连接类型。MAC帧与connType需连续发出，不能在此处等待服务端响应，
	//否则会与服务端"先读connType再回复"的流程互相等待造成死锁。
	if _, err := c.Write([]byte(connType)); err != nil {
		return nil, err
	}
	if needMacReport {
		//读取服务端的MAC校验结果（服务端在要求上报MAC时一定会返回该标志）
		//此处必须设置读取超时，避免服务端异常时客户端永久阻塞。
		c.SetReadDeadlineBySecond(5)
		flag, err := c.ReadFlag()
		c.ClearReadDeadline()
		if err != nil {
			return nil, err
		}
		switch flag {
		case common.VERIFY_MAC_EER:
			return nil, errors.New("MAC address is not in the server whitelist, connection rejected")
		case common.VERIFY_MAC_OK:
			logs.Info("MAC address verification passed")
		}
	}
	c.SetAlive(tp)

	return c, nil
}

// http proxy connection
func NewHttpProxyConn(url *url.URL, remoteAddr string) (net.Conn, error) {
	req, err := http.NewRequest("CONNECT", "http://"+remoteAddr, nil)
	if err != nil {
		return nil, err
	}
	password, _ := url.User.Password()
	req.Header.Set("Authorization", "Basic "+basicAuth(strings.Trim(url.User.Username(), " "), password))
	// we make a http proxy request
	proxyConn, err := net.Dial("tcp", url.Host)
	if err != nil {
		return nil, err
	}
	if err := req.Write(proxyConn); err != nil {
		return nil, err
	}
	res, err := http.ReadResponse(bufio.NewReader(proxyConn), req)
	if err != nil {
		return nil, err
	}
	_ = res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New("Proxy error " + res.Status)
	}
	return proxyConn, nil
}

// get a basic auth string
func basicAuth(username, password string) string {
	auth := username + ":" + password
	return base64.StdEncoding.EncodeToString([]byte(auth))
}

func getRemoteAddressFromServer(rAddr string, localConn *net.UDPConn, md5Password, role string, add int) error {
	rAddr, err := getNextAddr(rAddr, add)
	if err != nil {
		logs.Error(err)
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", rAddr)
	if err != nil {
		return err
	}
	if _, err := localConn.WriteTo(common.GetWriteStr(md5Password, role), addr); err != nil {
		return err
	}
	return nil
}

func handleP2PUdp(localAddr, rAddr, md5Password, role string) (remoteAddress string, c net.PacketConn, err error) {
	// 服务端未正确配置 p2p_ip / p2p_port 时会返回空地址或 ":0"，
	// 这里提前校验并给出明确提示，避免只报 strconv.Atoi 之类的难懂错误（#126）
	if host, port, e := net.SplitHostPort(rAddr); e != nil || host == "" || port == "" || port == "0" {
		err = fmt.Errorf("invalid p2p server address %q, please set p2p_ip and p2p_port in nps.conf", rAddr)
		logs.Error(err)
		return
	}
	// 统一成 IP:port 形式，便于与对端报文中的地址做比较（p2p_ip 也支持域名）
	if u, e := net.ResolveUDPAddr("udp", rAddr); e == nil {
		rAddr = u.String()
	}
	localConn, err := newUdpConnByAddr(localAddr)
	if err != nil {
		return
	}
	defer localConn.Close()
	err = getRemoteAddressFromServer(rAddr, localConn, md5Password, role, 0)
	if err != nil {
		logs.Error(err)
		return
	}
	err = getRemoteAddressFromServer(rAddr, localConn, md5Password, role, 1)
	if err != nil {
		logs.Error(err)
		return
	}
	err = getRemoteAddressFromServer(rAddr, localConn, md5Password, role, 2)
	if err != nil {
		logs.Error(err)
		return
	}
	var remoteAddr1, remoteAddr2, remoteAddr3 string
	// 修复：添加超时，避免无限等待远端响应
	localConn.SetReadDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 1024)
	for {
		var n int
		var addr *net.UDPAddr
		n, addr, err = localConn.ReadFromUDP(buf)
		if err != nil {
			localConn.SetReadDeadline(time.Time{})
			return
		}
		rAddr2, _ := getNextAddr(rAddr, 1)
		rAddr3, _ := getNextAddr(rAddr, 2)
		switch addr.String() {
		case rAddr:
			remoteAddr1 = string(buf[:n])
		case rAddr2:
			remoteAddr2 = string(buf[:n])
		case rAddr3:
			remoteAddr3 = string(buf[:n])
		}
		if remoteAddr1 != "" && remoteAddr2 != "" && remoteAddr3 != "" {
			break
		}
	}
	localConn.SetReadDeadline(time.Time{})
	if remoteAddress, err = sendP2PTestMsg(localConn, remoteAddr1, remoteAddr2, remoteAddr3); err != nil {
		return
	}
	// 说明：sendP2PTestMsg 内部已 defer localConn.Close()，此处端口已释放，可直接重新绑定（#126）
	c, err = newUdpConnByAddr(localAddr)
	return
}

func sendP2PTestMsg(localConn *net.UDPConn, remoteAddr1, remoteAddr2, remoteAddr3 string) (string, error) {
	logs.Trace(remoteAddr3, remoteAddr2, remoteAddr1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interval, err := getAddrInterval(remoteAddr1, remoteAddr2, remoteAddr3)
	if err != nil {
		return "", err
	}
	go func() {
		addr, err := getNextAddr(remoteAddr3, interval)
		if err != nil {
			return
		}
		remoteUdpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return
		}
		logs.Trace("try send test packet to target %s", addr)
		ticker := time.NewTicker(time.Millisecond * 500)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := localConn.WriteTo([]byte(common.WORK_P2P_CONNECT), remoteUdpAddr); err != nil {
					return
				}
			}
		}
	}()
	if interval != 0 {
		ip := common.GetIpByAddr(remoteAddr2)
		go func() {
			ports := getRandomPortArr(common.GetPortByAddr(remoteAddr3), common.GetPortByAddr(remoteAddr3)+interval*50)
			for i := 0; i <= 50; i++ {
				go func(port int) {
					trueAddress := ip + ":" + strconv.Itoa(port)
					logs.Trace("try send test packet to target %s", trueAddress)
					remoteUdpAddr, err := net.ResolveUDPAddr("udp", trueAddress)
					if err != nil {
						return
					}
					ticker := time.NewTicker(time.Second * 2)
					defer ticker.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							if _, err := localConn.WriteTo([]byte(common.WORK_P2P_CONNECT), remoteUdpAddr); err != nil {
								return
							}
						}
					}
				}(ports[i])
				time.Sleep(time.Millisecond * 10)
			}
		}()

	}

	buf := make([]byte, 10)
	for {
		localConn.SetReadDeadline(time.Now().Add(time.Second * 10))
		n, addr, err := localConn.ReadFromUDP(buf)
		localConn.SetReadDeadline(time.Time{})
		if err != nil {
			break
		}
		switch string(buf[:n]) {
		case common.WORK_P2P_SUCCESS:
			for i := 20; i > 0; i-- {
				if _, err = localConn.WriteTo([]byte(common.WORK_P2P_END), addr); err != nil {
					return "", err
				}
			}
			return addr.String(), nil
		case common.WORK_P2P_END:
			logs.Trace("Remotely Address %s Reply Packet Successfully Received", addr.String())
			return addr.String(), nil
		case common.WORK_P2P_CONNECT:
			go func() {
				for i := 20; i > 0; i-- {
					logs.Trace("try send receive success packet to target %s", addr.String())
					if _, err = localConn.WriteTo([]byte(common.WORK_P2P_SUCCESS), addr); err != nil {
						return
					}
					time.Sleep(time.Second)
				}
			}()
		default:
			continue
		}
	}
	return "", errors.New("connect to the target failed, maybe the nat type is not support p2p")
}

func newUdpConnByAddr(addr string) (*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	return udpConn, nil
}

func getNextAddr(addr string, n int) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", errors.New(fmt.Sprintf("the format of %s incorrect", addr))
	}
	if p, err := strconv.Atoi(port); err != nil {
		return "", err
	} else {
		return net.JoinHostPort(host, strconv.Itoa(p+n)), nil
	}
}

func getAddrInterval(addr1, addr2, addr3 string) (int, error) {
	p1, err := getAddrPort(addr1)
	if err != nil {
		return 0, err
	}
	p2, err := getAddrPort(addr2)
	if err != nil {
		return 0, err
	}
	p3, err := getAddrPort(addr3)
	if err != nil {
		return 0, err
	}
	interVal := int(math.Floor(math.Min(math.Abs(float64(p3-p2)), math.Abs(float64(p2-p1)))))
	if p3-p1 < 0 {
		return -interVal, nil
	}
	return interVal, nil
}

// getAddrPort 从 host:port 中取出端口，兼容 IPv6（[::1]:8029）。
func getAddrPort(addr string) (int, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, errors.New(fmt.Sprintf("the format of %s incorrect", addr))
	}
	return strconv.Atoi(port)
}

func getRandomPortArr(min, max int) []int {
	if min > max {
		min, max = max, min
	}
	addrAddr := make([]int, max-min+1)
	for i := min; i <= max; i++ {
		addrAddr[max-i] = i
	}
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	var ri, temp int
	for i := max - min; i > 0; i-- {
		ri = r.Int() % i
		temp = addrAddr[i]
		addrAddr[i] = addrAddr[ri]
		addrAddr[ri] = temp
	}
	return addrAddr
}
