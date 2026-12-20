package server

import (
	"errors"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"ehang.io/nps/lib/version"

	"ehang.io/nps/bridge"
	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/rate"
	"ehang.io/nps/server/proxy"
	"ehang.io/nps/server/tool"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/logs"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
)

var (
	Bridge  *bridge.Bridge
	RunList sync.Map //map[int]interface{}
)

// init 仅做不依赖配置文件的初始化。
// 全局密码认证缓存的 TTL 依赖 nps.conf，必须由 InitGlobalIpAuthCache()
// 在 beego.LoadAppConfig 之后调用，否则读不到 global_auth_ip_ttl_hours。
func init() {
	RunList = sync.Map{}
}

// InitGlobalIpAuthCache 从 nps.conf 读取全局密码认证缓存 TTL 并初始化。
//
// 注意：此函数必须在 beego.LoadAppConfig 加载 nps.conf 之后调用。
// 早期版本把它放在包级 init() 中，但 Go 的包初始化先于 main 执行，
// 此时 beego 尚未加载配置文件，读不到 global_auth_ip_ttl_hours，
// 导致该配置永远不生效（始终回落到默认 48 小时）。
func InitGlobalIpAuthCache() {
	// Read TTL from nps.conf, default to 48 hours if not set or invalid
	authTTLDurationHours, err := beego.AppConfig.Int("global_auth_ip_ttl_hours")
	if err != nil || authTTLDurationHours <= 0 {
		authTTLDurationHours = 48 // Default to 48 hours
		logs.Info("global_auth_ip_ttl_hours not configured or invalid in nps.conf, using default: %d hours", authTTLDurationHours)
	}
	authTTL := time.Duration(authTTLDurationHours) * time.Hour

	// Cleanup interval (can also be made configurable if needed)
	cleanupInterval := 5 * time.Minute

	proxy.InitGlobalIpAuthCache(authTTL, cleanupInterval)
}

// init task from db
func InitFromCsv() {
	//Add a public password
	if vkey := beego.AppConfig.String("public_vkey"); vkey != "" {
		c := file.NewClient(vkey, true, true)
		file.GetDb().NewClient(c)
		RunList.Store(c.Id, nil)
		//RunList[c.Id] = nil
	}
	//Initialize services in server-side files
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		if value.(*file.Tunnel).Status {
			AddTask(value.(*file.Tunnel))
		}
		return true
	})
}

// get bridge command
func DealBridgeTask() {
	for {
		select {
		case t := <-Bridge.OpenTask:
			StartTask(t.Id)
		case t := <-Bridge.CloseTask:
			StopServer(t.Id)
		case id := <-Bridge.CloseClient:
			DelTunnelAndHostByClientId(id, true)
			if v, ok := file.GetDb().JsonDb.Clients.Load(id); ok {
				if v.(*file.Client).NoStore {
					file.GetDb().DelClient(id)
				}
			}
		case s := <-Bridge.SecretChan:
			logs.Trace("New secret connection, addr", s.Conn.Conn.RemoteAddr())
			if t := file.GetDb().GetTaskByMd5Password(s.Password); t != nil {
				if t.Status {
					go proxy.NewBaseServer(Bridge, t).DealClient(s.Conn, t.Client, t.Target.TargetStr, nil, common.CONN_TCP, nil, t.Flow, t.Target.LocalProxy, nil, nil)
				} else {
					s.Conn.Close()
					logs.Trace("This key %s cannot be processed,status is close", s.Password)
				}
			} else {
				logs.Trace("This key %s cannot be processed", s.Password)
				s.Conn.Close()
			}
		}
	}
}

// start a new server
func StartNewServer(bridgePort int, cnf *file.Tunnel, bridgeType string, bridgeDisconnect int) {
	Bridge = bridge.NewTunnel(bridgePort, bridgeType, common.GetBoolByStr(beego.AppConfig.String("ip_limit")), RunList, bridgeDisconnect)
	// 启动流量持久化（只启动一次，避免每次 AddTask 创建泄漏的 goroutine）
	if minute, err := beego.AppConfig.Int("flow_store_interval"); err == nil && minute > 0 {
		go flowSession(time.Minute * time.Duration(minute))
	}
	// 启动后台 IO 速率采集，Dashboard 直接读缓存，无需 Sleep
	tool.StartIORateCollector()
	go func() {
		if err := Bridge.StartTunnel(); err != nil {
			logs.Error("start server bridge error", err)
			os.Exit(0)
		}
	}()
	if p, err := beego.AppConfig.Int("p2p_port"); err == nil {
		go proxy.NewP2PServer(p).Start()
		go proxy.NewP2PServer(p + 1).Start()
		go proxy.NewP2PServer(p + 2).Start()
	}
	go DealBridgeTask()
	go dealClientFlow()
	go dealClientExpire()
	if svr := NewMode(Bridge, cnf); svr != nil {
		if err := svr.Start(); err != nil {
			logs.Error(err)
		}
		RunList.Store(cnf.Id, svr)
		//RunList[cnf.Id] = svr
	} else {
		logs.Error("Incorrect startup mode %s", cnf.Mode)
	}
}

func dealClientFlow() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			dealClientData()
		}
	}
}

// dealClientExpire 周期性扫描客户端到期时间，过期则自动暂停
func dealClientExpire() {
	// 启动时立即检查一次，避免重启后到期客户端最多 1 分钟内才被暂停
	checkClientExpire()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			checkClientExpire()
		}
	}
}

// checkClientExpire 遍历所有客户端，若 ExpireTime 已过则将 Status 置为 false 并断开连接
func checkClientExpire() {
	now := time.Now()
	changed := false
	file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
		v, ok := value.(*file.Client)
		if !ok || v == nil {
			return true
		}
		if v.ExpireTime == "" || !v.Status {
			return true
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", v.ExpireTime, time.Local)
		if err != nil {
			return true
		}
		if now.Before(t) {
			return true
		}
		v.Status = false
		changed = true
		logs.Info("client id %d (remark: %s) expired at %s, auto paused", v.Id, v.Remark, v.ExpireTime)
		DelClientConnect(v.Id)
		return true
	})
	if changed {
		file.GetDb().JsonDb.StoreClientsToJsonFile()
	}
}

// new a server by mode name
func NewMode(Bridge *bridge.Bridge, c *file.Tunnel) proxy.Service {
	var service proxy.Service
	switch c.Mode {
	case "tcp", "file":
		service = proxy.NewTunnelModeServer(proxy.ProcessTunnel, Bridge, c)
	case "socks5":
		service = proxy.NewSock5ModeServer(Bridge, c)
	case "mixProxy":
		service = proxy.NewMixModeServer(Bridge, c)
	case "httpProxy":
		service = proxy.NewTunnelModeServer(proxy.ProcessHttp, Bridge, c)
	case "tcpTrans":
		service = proxy.NewTunnelModeServer(proxy.HandleTrans, Bridge, c)
	case "udp":
		service = proxy.NewUdpModeServer(Bridge, c)
	case "webServer":
		InitFromCsv()
		t := &file.Tunnel{
			Port:   0,
			Mode:   "httpHostServer",
			Status: true,
		}
		AddTask(t)
		service = proxy.NewWebServer(Bridge)
	case "httpHostServer":
		httpPort, _ := beego.AppConfig.Int("http_proxy_port")
		httpsPort, _ := beego.AppConfig.Int("https_proxy_port")
		useCache, _ := beego.AppConfig.Bool("http_cache")
		cacheLen, _ := beego.AppConfig.Int("http_cache_length")
		addOrigin, _ := beego.AppConfig.Bool("http_add_origin_header")
		service = proxy.NewHttp(Bridge, c, httpPort, httpsPort, useCache, cacheLen, addOrigin)
	}
	return service
}

// stop server
func StopServer(id int) error {
	//if v, ok := RunList[id]; ok {
	if v, ok := RunList.Load(id); ok {
		if svr, ok := v.(proxy.Service); ok {
			if err := svr.Close(); err != nil {
				logs.Error("stop server id %d error", id, err)
			}
		} else {
			logs.Warn("stop server id %d error", id)
		}
		RunList.Delete(id)
		if t, err := file.GetDb().GetTask(id); err == nil {
			t.Status = false
			logs.Info("close port %d,remark %s,client id %d,task id %d", t.Port, t.Remark, t.Client.Id, t.Id)
			file.GetDb().UpdateTask(t)
		}
		return nil
	}
	return errors.New("task is not running")
}

// add task
func AddTask(t *file.Tunnel) error {
	if t.Mode == "secret" || t.Mode == "p2p" {
		logs.Info("secret task %s start ", t.Remark)
		//RunList[t.Id] = nil
		RunList.Store(t.Id, nil)
		return nil
	}
	if err := ensureTaskPort(t); err != nil {
		logs.Error("taskId %d task %s start error: %s", t.Id, t.Remark, err.Error())
		return err
	}
	// 服务端出网代理强制要求至少一个代理账号
	if err := proxy.EnsureAccountAuth(t); err != nil {
		logs.Error("taskId %d task %s start error: %s", t.Id, t.Remark, err.Error())
		return err
	}
	if b := tool.TestServerPort(t.Port, t.Mode); !b && t.Mode != "httpHostServer" {
		logs.Error("taskId %d start error port %d open failed", t.Id, t.Port)
		return errors.New("the port open error")
	}
	if svr := NewMode(Bridge, t); svr != nil {
		logs.Info("tunnel task %s start mode：%s port %d", t.Remark, t.Mode, t.Port)
		//RunList[t.Id] = svr
		RunList.Store(t.Id, svr)
		go func() {
			if err := svr.Start(); err != nil {
				logs.Error("clientId %d taskId %d start error %s", t.Client.Id, t.Id, err)
				//delete(RunList, t.Id)
				RunList.Delete(t.Id)
				return
			}
		}()
	} else {
		return errors.New("the mode is not correct")
	}
	return nil
}

// ensureTaskPort 为未指定服务端端口的隧道自动分配一个可用端口（#144）。
// secret/p2p 不监听独立端口，httpHostServer 使用 http_proxy_port，均无需分配。
func ensureTaskPort(t *file.Tunnel) error {
	if t.Port > 0 {
		return nil
	}
	switch t.Mode {
	case "secret", "p2p", "httpHostServer":
		return nil
	}
	p := tool.GenerateServerPort(t.Mode)
	if p <= 0 {
		return errors.New("no available server port to assign")
	}
	logs.Info("task %s has no server port, auto assigned %d", t.Remark, p)
	t.Port = p
	return nil
}

// start task
func StartTask(id int) error {
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		return err
	}
	// 启动失败必须向上返回，避免页面显示「已启动」但端口没监听
	if err := AddTask(t); err != nil {
		return err
	}
	t.Status = true
	file.GetDb().UpdateTask(t)
	return nil
}

// delete task
func DelTask(id int) error {
	//if _, ok := RunList[id]; ok {
	if _, ok := RunList.Load(id); ok {
		if err := StopServer(id); err != nil {
			return err
		}
	}
	return file.GetDb().DelTask(id)
}

// get task list by page num
func GetTunnel(start, length int, typeVal string, clientId int, search string, sortField string, order string) ([]*file.Tunnel, int) {
	all_list := make([]*file.Tunnel, 0)

	// collect + fill runtime fields before sort/paginate
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*file.Tunnel)
		if (typeVal != "" && v.Mode != typeVal || (clientId != 0 && v.Client.Id != clientId)) || (typeVal == "" && clientId != v.Client.Id) {
			return true
		}
		if search != "" {
			targetStr := ""
			if v.Target != nil {
				targetStr = v.Target.TargetStr
			}
			if !(v.Id == common.GetIntNoErrByStr(search) || v.Port == common.GetIntNoErrByStr(search) || strings.Contains(v.Password, search) || strings.Contains(v.Remark, search) || strings.Contains(targetStr, search)) {
				return true
			}
		}
		if v.Client != nil {
			if _, ok := Bridge.Client.Load(v.Client.Id); ok {
				v.Client.IsConnect = true
			} else {
				v.Client.IsConnect = false
			}
		}
		if _, ok := RunList.Load(v.Id); ok {
			v.RunStatus = true
		} else {
			v.RunStatus = false
		}
		all_list = append(all_list, v)
		return true
	})
	file.SortTunnels(all_list, sortField, order)

	cnt := len(all_list)
	if start < 0 {
		start = 0
	}
	if length <= 0 || start >= cnt {
		return []*file.Tunnel{}, cnt
	}
	end := start + length
	if end > cnt {
		end = cnt
	}
	return all_list[start:end], cnt
}

// GetHostList returns hosts with client online status filled before sort/pagination.
func GetHostList(start, length int, clientId int, search, sortField, order string) ([]*file.Host, int) {
	// ensure Client.IsConnect is current for sort and display
	dealClientData()
	return file.GetDb().GetHost(start, length, clientId, search, sortField, order)
}

// get client list
func GetClientList(start, length int, search, sort, order string, clientId int) (list []*file.Client, cnt int) {
	// 先创建本机客户端
	localClient := createLocalhostClient()

	// 检查搜索条件是否匹配本机客户端
	includeLocalhost := shouldIncludeLocalhost(localClient, search, clientId)

	// 获取数据库中的客户端列表
	var dbList []*file.Client
	var dbCnt int

	if includeLocalhost {
		// 如果包含本机客户端，需要调整分页参数
		if start > 0 {
			// 本机客户端占第一位，所以数据库查询的start需要减1
			dbList, dbCnt = file.GetDb().GetClientList(start-1, length, search, sort, order, clientId)
		} else {
			// start为0，本机客户端会占用一个位置，所以数据库查询的length需要减1
			if length > 0 {
				dbList, dbCnt = file.GetDb().GetClientList(start, length-1, search, sort, order, clientId)
			} else {
				dbList, dbCnt = file.GetDb().GetClientList(start, length, search, sort, order, clientId)
			}
		}
		cnt = dbCnt + 1 // 总数要加上本机客户端

		// 构建返回列表
		if start == 0 {
			// 本机客户端应该在第一位
			list = append([]*file.Client{localClient}, dbList...)
		} else {
			// 本机客户端不在当前页
			list = dbList
		}
	} else {
		// 不包含本机客户端，直接查询数据库
		list, cnt = file.GetDb().GetClientList(start, length, search, sort, order, clientId)
	}

	dealClientData()
	return
}

// 创建本机客户端（列表展示用，复用 file.NewLocalhostClient 统一字段）
func createLocalhostClient() *file.Client {
	localClient := file.NewLocalhostClient()
	localClient.Version = "localhost"
	localClient.CreateTime = "本机服务器"
	localClient.LastOnlineTime = time.Now().Format("2006-01-02 15:04:05")
	localClient.Addr = "127.0.0.1"
	localClient.BlackIpList = file.AccessList{}

	// Rate 仅用于前端列表渲染，不参与实际连接限速
	localClient.Rate = &rate.Rate{NowRate: 0}

	// 统计本机客户端的隧道和流量
	calculateLocalhostStats(localClient)

	return localClient
}

// 检查是否应该包含本机客户端
func shouldIncludeLocalhost(localClient *file.Client, search string, clientId int) bool {
	// 如果指定了特定客户端ID且不是本机，则不包含
	if clientId != 0 && clientId != common.LOCALHOST_CLIENT_ID {
		return false
	}

	// 如果有搜索条件，检查是否匹配
	if search != "" {
		searchInt := common.GetIntNoErrByStr(search)
		if !(localClient.Id == searchInt ||
			strings.Contains(localClient.VerifyKey, search) ||
			strings.Contains(localClient.Remark, search)) {
			return false
		}
	}

	return true
}

// 计算本机客户端的统计信息
func calculateLocalhostStats(localClient *file.Client) {
	var tunnelCount int
	var hostCount int
	var inletFlow, exportFlow int64

	// 统计本机客户端的隧道数量和流量
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*file.Tunnel)
		if v.Client.Id == common.LOCALHOST_CLIENT_ID {
			tunnelCount++
			inletFlow += v.Flow.InletFlow
			exportFlow += v.Flow.ExportFlow
		}
		return true
	})

	// 统计本机客户端的域名解析数量和流量
	file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*file.Host)
		if v.Client.Id == common.LOCALHOST_CLIENT_ID {
			hostCount++
			inletFlow += v.Flow.InletFlow
			exportFlow += v.Flow.ExportFlow
		}
		return true
	})

	localClient.MaxTunnelNum = tunnelCount + hostCount
	localClient.Flow.InletFlow = inletFlow
	localClient.Flow.ExportFlow = exportFlow
}

func dealClientData() {
	//logs.Info("dealClientData.........")

	file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*file.Client)
		if vv, ok := Bridge.Client.Load(v.Id); ok {
			v.IsConnect = true
			v.LastOnlineTime = time.Now().Format("2006-01-02 15:04:05")
			v.Version = vv.(*bridge.Client).Version
		} else {
			v.IsConnect = false
		}
		//v.Flow.InletFlow = 0
		//v.Flow.ExportFlow = 0
		//if len(file.GetDb().JsonDb.Hosts) == 0 {
		//
		//}
		//var inflow int64 = 0
		//var outflow int64 = 0
		//file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
		//	h := value.(*file.Host)
		//	if h.Client.Id == v.Id {
		//		inflow  += h.Flow.InletFlow
		//		outflow += h.Flow.ExportFlow
		//	}
		//	return true
		//})
		//file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		//	t := value.(*file.Tunnel)
		//	if t.Client.Id == v.Id {
		//		inflow  += t.Flow.InletFlow
		//		outflow += t.Flow.ExportFlow
		//	}
		//	return true
		//})
		//
		//if inflow >0 || outflow >0{
		//	v.Flow.InletFlow = inflow
		//	v.Flow.ExportFlow = outflow
		//}
		return true
	})
	return
}

// delete all host and tasks by client id
func DelTunnelAndHostByClientId(clientId int, justDelNoStore bool) {
	var ids []int
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*file.Tunnel)
		if justDelNoStore && !v.NoStore {
			return true
		}
		if v.Client.Id == clientId {
			ids = append(ids, v.Id)
		}
		return true
	})
	for _, id := range ids {
		DelTask(id)
	}
	ids = ids[:0]
	file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*file.Host)
		if justDelNoStore && !v.NoStore {
			return true
		}
		if v.Client.Id == clientId {
			ids = append(ids, v.Id)
		}
		return true
	})
	for _, id := range ids {
		file.GetDb().DelHost(id)
	}
}

// close the client
func DelClientConnect(clientId int) {
	Bridge.DelClient(clientId)
}

func GetDashboardData() map[string]interface{} {
	data := make(map[string]interface{})
	data["version"] = version.VERSION
	data["hostCount"] = common.GeSynctMapLen(file.GetDb().JsonDb.Hosts)
	data["clientCount"] = common.GeSynctMapLen(file.GetDb().JsonDb.Clients)
	if beego.AppConfig.String("public_vkey") != "" { //remove public vkey
		data["clientCount"] = data["clientCount"].(int) - 1
	}
	dealClientData()
	c := 0
	var in, out int64
	file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*file.Client)
		if v.IsConnect {
			c += 1
		}
		in += v.Flow.InletFlow
		out += v.Flow.ExportFlow
		return true
	})
	data["clientOnlineCount"] = c
	data["inletFlowCount"] = int(in)
	data["exportFlowCount"] = int(out)
	var tcp, udp, secret, socks5, p2p, http int
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		switch value.(*file.Tunnel).Mode {
		case "tcp":
			tcp += 1
		case "socks5":
			socks5 += 1
		case "mixProxy":
			socks5 += 1
			http += 1
		case "httpProxy":
			http += 1
		case "udp":
			udp += 1
		case "p2p":
			p2p += 1
		case "secret":
			secret += 1
		}
		return true
	})

	data["tcpC"] = tcp
	data["udpCount"] = udp
	data["socks5Count"] = socks5
	data["httpProxyCount"] = http
	data["secretCount"] = secret
	data["p2pCount"] = p2p
	data["bridgeType"] = beego.AppConfig.String("bridge_type")
	data["httpProxyPort"] = beego.AppConfig.String("http_proxy_port")
	data["httpsProxyPort"] = beego.AppConfig.String("https_proxy_port")
	data["ipLimit"] = beego.AppConfig.String("ip_limit")
	data["flowStoreInterval"] = beego.AppConfig.String("flow_store_interval")
	data["serverIp"] = beego.AppConfig.String("p2p_ip")
	data["p2pPort"] = beego.AppConfig.String("p2p_port")
	data["logLevel"] = beego.AppConfig.String("log_level")
	tcpCount := 0

	file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
		tcpCount += int(value.(*file.Client).NowConn)
		return true
	})
	data["tcpCount"] = tcpCount
	cpuPercet, _ := cpu.Percent(0, true)
	var cpuAll float64
	for _, v := range cpuPercet {
		cpuAll += v
	}
	loads, _ := load.Avg()
	data["load"] = loads.String()
	data["cpu"] = math.Round(cpuAll / float64(len(cpuPercet)))
	swap, _ := mem.SwapMemory()
	data["swap_mem"] = math.Round(swap.UsedPercent)
	vir, _ := mem.VirtualMemory()
	data["virtual_mem"] = math.Round(vir.UsedPercent)
	// IO 速率从后台缓存读取，无需 Sleep 500ms
	if cached, ok := tool.IORateCache.Load().(map[string]uint64); ok {
		data["io_send"] = cached["io_send"]
		data["io_recv"] = cached["io_recv"]
	}
	conn, _ := net.ProtoCounters(nil)
	for _, v := range conn {
		data[v.Protocol] = v.Stats["CurrEstab"]
	}
	//chart
	var fg int
	tool.ServerStatusMu.RLock()
	statusLen := len(tool.ServerStatus)
	if statusLen >= 10 {
		fg = statusLen / 10
		for i := 0; i <= 9; i++ {
			data["sys"+strconv.Itoa(i+1)] = tool.ServerStatus[i*fg]
		}
	}
	tool.ServerStatusMu.RUnlock()
	return data
}

// 实例化流量数据到文件
func flowSession(m time.Duration) {
	ticker := time.NewTicker(m)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			file.GetDb().JsonDb.StoreHostToJsonFile()
			file.GetDb().JsonDb.StoreTasksToJsonFile()
			file.GetDb().JsonDb.StoreClientsToJsonFile()
			file.GetDb().JsonDb.StoreGlobalToJsonFile()
		}
	}
}
