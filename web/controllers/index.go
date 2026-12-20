package controllers

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"ehang.io/nps/lib/certmgr"
	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/hostguard"
	"ehang.io/nps/lib/proxyauth"
	"ehang.io/nps/server"
	"ehang.io/nps/server/tool"
	"github.com/astaxie/beego/logs"

	"github.com/astaxie/beego"
)

type IndexController struct {
	BaseController
}

// getClientOrCreateLocalhost 获取客户端或创建本机客户端
func (s *IndexController) getClientOrCreateLocalhost(clientId int) (*file.Client, error) {
	if clientId == common.LOCALHOST_CLIENT_ID {
		// 创建虚拟的本机客户端（所有字段统一由 file.NewLocalhostClient 构造）
		return file.NewLocalhostClient(), nil
	}
	return file.GetDb().GetClient(clientId)
}

// Root 处理根路径访问，不返回任何内容
func (s *IndexController) Root() {
	// 不返回任何内容，直接返回空响应
	s.Ctx.Output.SetStatus(404)
	s.Ctx.Output.Body([]byte(""))
}

func (s *IndexController) Index() {
	s.Data["web_base_url"] = beego.AppConfig.String("web_base_url")
	s.Data["data"] = server.GetDashboardData()
	s.Data["certInfo"] = certDashboardInfo()
	s.SetInfo("dashboard")
	s.display("index/index")
}

// certDashboardInfo 汇总证书到期情况，用于仪表盘倒计时卡片
func certDashboardInfo() map[string]interface{} {
	info := map[string]interface{}{
		"Total": 0, "Valid": 0, "Expiring": 0, "Expired": 0, "Error": 0,
		"NearestDomain": "", "NearestDays": -1, "NearestId": 0, "NearestExpiresAt": int64(0),
		"NearestTone": "none", "NearestExpiresText": "",
	}
	mgr := certmgr.GetManager()
	now := time.Now()
	certs := mgr.ListCerts()
	info["Total"] = len(certs)
	nearest := int64(-1)
	for _, c := range certs {
		switch mgr.StatusOf(c, now) {
		case "valid":
			info["Valid"] = info["Valid"].(int) + 1
		case "expiring":
			info["Expiring"] = info["Expiring"].(int) + 1
		case "expired":
			info["Expired"] = info["Expired"].(int) + 1
		case "error":
			info["Error"] = info["Error"].(int) + 1
		}
		if c.ExpiresAt > 0 {
			days := int64((c.ExpiresAt - now.Unix() + 86399) / 86400)
			if days < 0 {
				days = 0
			}
			if nearest < 0 || days < nearest {
				nearest = days
				info["NearestDomain"] = c.PrimaryDomain()
				info["NearestDays"] = days
				info["NearestId"] = c.Id
				info["NearestExpiresAt"] = c.ExpiresAt
				info["NearestExpiresText"] = time.Unix(c.ExpiresAt, 0).Format("2006-01-02 15:04")
				tone := "ok"
				if days <= 3 {
					tone = "danger"
				} else if days <= 14 {
					tone = "warn"
				}
				info["NearestTone"] = tone
			}
		}
	}
	return info
}

func (s *IndexController) Help() {
	s.SetInfo("about")
	s.display("index/help")
}

func (s *IndexController) Tcp() {
	s.SetInfo("tcp")
	s.SetType("tcp")
	s.display("index/list")
}

func (s *IndexController) Udp() {
	s.SetInfo("udp")
	s.SetType("udp")
	s.display("index/list")
}

func (s *IndexController) Socks5() {
	s.SetInfo("socks5")
	s.SetType("socks5")
	s.display("index/list")
}

func (s *IndexController) Http() {
	s.SetInfo("http proxy")
	s.SetType("httpProxy")
	s.display("index/list")
}

func (s *IndexController) File() {
	s.SetInfo("file server")
	s.SetType("file")
	s.display("index/list")
}

func (s *IndexController) Secret() {
	s.SetInfo("secret")
	s.SetType("secret")
	s.display("index/list")
}

func (s *IndexController) P2p() {
	s.SetInfo("p2p")
	s.SetType("p2p")
	s.display("index/list")
}

func (s *IndexController) Host() {
	s.SetInfo("host")
	s.SetType("hostServer")
	s.display("index/list")
}

func (s *IndexController) All() {
	s.Data["menu"] = "client"
	clientId := s.getEscapeString("client_id")
	s.Data["client_id"] = clientId
	s.SetInfo("client id:" + clientId)
	s.display("index/list")
}

func (s *IndexController) GetTunnel() {
	start, length := s.GetAjaxParams()
	taskType := s.getEscapeString("type")
	clientId := s.GetIntNoErr("client_id")
	list, cnt := server.GetTunnel(start, length, taskType, clientId, s.getEscapeString("search"), s.getEscapeString("sort"), s.getEscapeString("order"))
	// 注入近 7 天流量合计（隧道列表直接展示，避免逐行请求图表接口）
	flowTotals := file.GetFlowStatManager().TotalsByTask(time.Now().UTC().AddDate(0, 0, -7))
	flowMap := make(map[string][2]int64, len(flowTotals))
	for id, v := range flowTotals {
		flowMap[strconv.Itoa(id)] = v
	}
	s.AjaxTable(list, cnt, cnt, map[string]interface{}{
		"flow_totals": flowMap,
	})
}

// aclModeFromString 将表单提交的 ACL 模式转换为整数
func (s *IndexController) aclModeFromString(v string) int {
	switch v {
	case "1", "white":
		return file.AclWhite
	case "2", "black":
		return file.AclBlack
	default:
		return file.AclOff
	}
}

func (s *IndexController) Add() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["type"] = s.getEscapeString("type")
		s.Data["client_id"] = s.getEscapeString("client_id")
		s.SetInfo("add tunnel")
		s.display()
	} else {
		clientId := s.GetIntNoErr("client_id")

		// 判断是否为本机客户端，如果是则自动设置LocalProxy为true
		localProxy := s.GetBoolNoErr("local_proxy")
		if clientId == common.LOCALHOST_CLIENT_ID {
			localProxy = true
		}

		t := &file.Tunnel{
			Port:                 s.GetIntNoErr("port"),
			ServerIp:             s.getEscapeString("server_ip"),
			Mode:                 s.getEscapeString("type"),
			Target:               &file.Target{TargetStr: s.getEscapeString("target"), LocalProxy: localProxy},
			Status:               true,
			Remark:               s.getEscapeString("remark"),
			Password:             s.getEscapeString("password"),
			LocalPath:            s.getEscapeString("local_path"),
			StripPre:             s.getEscapeString("strip_pre"),
			Flow:                 &file.Flow{},
			BypassGlobalPassword: s.GetBoolNoErr("bypass_global_password"),
			DestAclMode:          s.aclModeFromString(s.getEscapeString("dest_acl_mode")),
			DestAcl:              s.getEscapeString("dest_acl"),
		}
		s.applyProxyFields(t)

		if msg := validateTunnelInput(t.Mode, t.Target.TargetStr, t.Password, t.LocalPath); msg != "" {
			s.AjaxErr(msg)
			return
		}
		if clientId == 0 {
			s.AjaxErr("client is required")
			return
		}

		if t.Port <= 0 {
			t.Port = tool.GenerateServerPort(t.Mode)
		}

		if !tool.TestServerPort(t.Port, t.Mode) {
			s.AjaxErr("The port cannot be opened because it may has been occupied or is no longer allowed.")
			return
		}
		var err error
		if t.Client, err = s.getClientOrCreateLocalhost(clientId); err != nil {
			s.AjaxErr(err.Error())
			return
		}
		if t.Client.MaxTunnelNum != 0 && t.Client.GetTunnelNum() >= t.Client.MaxTunnelNum {
			s.AjaxErr("The number of tunnels exceeds the limit")
			return
		}
		if err := file.GetDb().NewTask(t); err != nil {
			s.AjaxErr(err.Error())
			return
		}
		// 代理账号必须在启动前落库：服务端出网代理启动时会校验至少一个账号
		if s.GetString("proxy_accounts_sync") == "1" {
			n, err := syncProxyAccounts(t.Id, s.GetString("proxy_accounts"))
			if err != nil {
				rollbackNewTunnel(t.Id)
				s.AjaxErr(err.Error())
				return
			}
			s.auditLog("proxy.account.sync", "tunnel:"+strconv.Itoa(t.Id), "同步代理账号 "+strconv.Itoa(n)+" 个")
		}
		if err := server.AddTask(t); err != nil {
			rollbackNewTunnel(t.Id)
			s.AjaxErr(err.Error())
			return
		}
		s.AjaxOkWithId("add success", t.Id)
	}
}

// PortCheck 实时校验隧道端口是否可用；suggest=1 时额外分配一个空闲端口。
// 返回字段：status、port（校验或建议的端口）、suggested（建议的空闲端口）、
// available、code（ok / occupied / range / invalid）、range（允许的端口范围）。
func (s *IndexController) PortCheck() {
	if s.GetIntNoErr("meta") == 1 {
		s.Data["json"] = map[string]interface{}{
			"status": 1,
			"range":  tool.AllowPortsText(),
		}
		s.ServeJSON()
		return
	}
	mode := s.getEscapeString("type")
	if mode == "" {
		mode = "tcp"
	}
	port := s.GetIntNoErr("port")
	code := "ok"
	available := true
	suggested := 0
	if s.GetIntNoErr("suggest") == 1 || port <= 0 {
		if sug := tool.GenerateServerPort(mode); sug > 0 {
			suggested = sug
			if port <= 0 {
				port = sug
			}
		} else if port <= 0 {
			available = false
			code = "occupied"
		}
	}
	if port > 0 {
		if ok, reason := tool.CheckServerPortDetail(port, mode); !ok {
			available = false
			code = reason
		}
	} else {
		available = false
		if code == "ok" {
			code = "invalid"
		}
	}
	s.Data["json"] = map[string]interface{}{
		"status":    1,
		"port":      port,
		"suggested": suggested,
		"available": available,
		"code":      code,
		"range":     tool.AllowPortsText(),
	}
	s.ServeJSON()
}

func (s *IndexController) GetOneTunnel() {
	id := s.GetIntNoErr("id")
	data := make(map[string]interface{})
	if t, err := file.GetDb().GetTask(id); err != nil {
		data["code"] = 0
	} else {
		data["code"] = 1
		data["data"] = t
		data["proxy_accounts"] = proxyauth.GetManager().ListByTunnel(id)
	}
	s.Data["json"] = data
	s.ServeJSON()
}

func (s *IndexController) Edit() {
	id := s.GetIntNoErr("id")
	if s.Ctx.Request.Method == "GET" {
		if t, err := file.GetDb().GetTask(id); err != nil {
			s.error()
		} else {
			s.Data["t"] = t
			s.Data["proxyAccounts"] = proxyAccountsJSON(id)
		}
		s.SetInfo("edit tunnel")
		s.display()
	} else {
		if t, err := file.GetDb().GetTask(id); err != nil {
			s.error()
		} else {
			mode := s.getEscapeString("type")
			target := s.getEscapeString("target")
			password := s.getEscapeString("password")
			localPath := s.getEscapeString("local_path")
			if msg := validateTunnelInput(mode, target, password, localPath); msg != "" {
				s.AjaxErr(msg)
				return
			}
			clientId := s.GetIntNoErr("client_id")
			if clientId == 0 {
				s.AjaxErr("client is required")
				return
			}
			if client, err := s.getClientOrCreateLocalhost(clientId); err != nil {
				s.AjaxErr("modified error,the client is not exist")
				return
			} else {
				t.Client = client
			}
			t.Mode = mode
			if s.GetIntNoErr("port") != t.Port {
				t.Port = s.GetIntNoErr("port")

				if t.Port <= 0 {
					t.Port = tool.GenerateServerPort(t.Mode)
				}

				if !tool.TestServerPort(s.GetIntNoErr("port"), t.Mode) {
					s.AjaxErr("The port cannot be opened because it may has been occupied or is no longer allowed.")
					return
				}
			}
			t.ServerIp = s.getEscapeString("server_ip")
			t.Target = &file.Target{TargetStr: target}
			t.Password = password
			t.Id = id
			t.LocalPath = localPath
			t.StripPre = s.getEscapeString("strip_pre")
			t.Remark = s.getEscapeString("remark")

			// 判断是否为本机客户端，如果是则自动设置LocalProxy为true
			localProxy := s.GetBoolNoErr("local_proxy")
			if clientId == common.LOCALHOST_CLIENT_ID {
				localProxy = true
			}
			t.Target.LocalProxy = localProxy
			t.BypassGlobalPassword = s.GetBoolNoErr("bypass_global_password")
			t.DestAclMode = s.aclModeFromString(s.getEscapeString("dest_acl_mode"))
			t.DestAcl = s.getEscapeString("dest_acl")
			s.applyProxyFields(t)
			file.GetDb().UpdateTask(t)
			// 账号同步必须在启动前完成：服务端出网代理启动时会校验至少一个账号
			if s.GetString("proxy_accounts_sync") == "1" {
				n, err := syncProxyAccounts(t.Id, s.GetString("proxy_accounts"))
				if err != nil {
					s.AjaxErr(err.Error())
					return
				}
				s.auditLog("proxy.account.sync", "tunnel:"+strconv.Itoa(t.Id), "同步代理账号 "+strconv.Itoa(n)+" 个")
			}
			server.StopServer(t.Id)
			if err := server.StartTask(t.Id); err != nil {
				s.AjaxErr(err.Error())
				return
			}
		}
		s.AjaxOk("modified success")
	}
}

func (s *IndexController) Stop() {
	id := s.GetIntNoErr("id")
	if err := server.StopServer(id); err != nil {
		s.AjaxErr("stop error")
		return
	}
	s.AjaxOk("stop success")
}

func (s *IndexController) Del() {
	id := s.GetIntNoErr("id")
	if err := server.DelTask(id); err != nil {
		s.AjaxErr("delete error")
		return
	}
	// 隧道删除后连带清理它的代理账号
	if err := proxyauth.GetManager().DeleteByTunnel(id); err != nil {
		logs.Warn("delete proxy accounts of tunnel %d error: %v", id, err)
	}
	s.AjaxOk("delete success")
}

func (s *IndexController) Start() {
	id := s.GetIntNoErr("id")
	if err := server.StartTask(id); err != nil {
		s.AjaxErr("start error")
		return
	}
	s.AjaxOk("start success")
}

func (s *IndexController) HostList() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["client_id"] = s.getEscapeString("client_id")
		s.Data["menu"] = "host"
		s.SetInfo("host list")
		s.display("index/hlist")
	} else {
		start, length := s.GetAjaxParams()
		clientId := s.GetIntNoErr("client_id")
		list, cnt := server.GetHostList(start, length, clientId, s.getEscapeString("search"), s.getEscapeString("sort"), s.getEscapeString("order"))
		s.AjaxTable(list, cnt, cnt, nil)
	}
}

func (s *IndexController) GetHost() {
	if s.Ctx.Request.Method == "POST" {
		data := make(map[string]interface{})
		if h, err := file.GetDb().GetHostById(s.GetIntNoErr("id")); err != nil {
			data["code"] = 0
		} else {
			data["data"] = h
			data["code"] = 1
		}
		s.Data["json"] = data
		s.ServeJSON()
	}
}

func (s *IndexController) DelHost() {
	id := s.GetIntNoErr("id")
	if err := file.GetDb().DelHost(id); err != nil {
		s.AjaxErr("delete error")
		return
	}
	s.AjaxOk("delete success")
}

func (s *IndexController) AddHost() {
	if s.Ctx.Request.Method == "GET" {
		s.Data["client_id"] = s.getEscapeString("client_id")
		s.Data["menu"] = "host"
		s.SetInfo("add host")
		s.display("index/hadd")
	} else {
		clientId := s.GetIntNoErr("client_id")
		host := s.getEscapeString("host")
		target := s.getEscapeString("target")
		if msg := validateHostInput(host, target); msg != "" {
			s.AjaxErr(msg)
			return
		}
		if clientId == 0 {
			s.AjaxErr("client is required")
			return
		}

		// 判断是否为本机客户端，如果是则自动设置LocalProxy为true
		localProxy := s.GetBoolNoErr("local_proxy")
		if clientId == common.LOCALHOST_CLIENT_ID {
			localProxy = true
		}

		h := &file.Host{
			Host:                 host,
			Target:               &file.Target{TargetStr: target, LocalProxy: localProxy},
			HeaderChange:         s.getEscapeString("header"),
			HostChange:           s.getEscapeString("hostchange"),
			Remark:               s.getEscapeString("remark"),
			Location:             s.getEscapeString("location"),
			Flow:                 &file.Flow{},
			Scheme:               s.getEscapeString("scheme"),
			CertId:               s.GetIntNoErr("cert_id"),
			KeyFilePath:          s.getEscapeString("key_file_path"),
			CertFilePath:         s.getEscapeString("cert_file_path"),
			AutoHttps:            s.GetBoolNoErr("AutoHttps"),
			BypassGlobalPassword: s.GetBoolNoErr("bypass_global_password"),
			PathRewrite:          s.getEscapeString("path_rewrite"),
			RedirectURL:          s.getEscapeString("redirect_url"),
		}
		s.applyHostSecurityFields(h)
		var err error
		if h.Client, err = s.getClientOrCreateLocalhost(clientId); err != nil {
			s.AjaxErr("add error the client can not be found")
			return
		}
		if h.Client.MaxTunnelNum != 0 && h.Client.GetTunnelNum() >= h.Client.MaxTunnelNum {
			s.AjaxErr("The number of tunnels exceeds the limit")
			return
		}

		if err := file.GetDb().NewHost(h); err != nil {
			s.AjaxErr("add fail" + err.Error())
			return
		}
		s.AjaxOkWithId("add success", h.Id)
	}
}

func (s *IndexController) EditHost() {
	id := s.GetIntNoErr("id")
	if s.Ctx.Request.Method == "GET" {
		s.Data["menu"] = "host"
		if h, err := file.GetDb().GetHostById(id); err != nil {
			s.error()
		} else {
			s.Data["h"] = h
		}
		s.SetInfo("edit")
		s.display("index/hedit")
	} else {
		if h, err := file.GetDb().GetHostById(id); err != nil {
			s.error()
		} else {
			host := s.getEscapeString("host")
			target := s.getEscapeString("target")
			if msg := validateHostInput(host, target); msg != "" {
				s.AjaxErr(msg)
				return
			}
			clientId := s.GetIntNoErr("client_id")
			if clientId == 0 {
				s.AjaxErr("client is required")
				return
			}
			if h.Host != host {
				tmpHost := new(file.Host)
				tmpHost.Host = host
				tmpHost.Location = s.getEscapeString("location")
				tmpHost.Scheme = s.getEscapeString("scheme")
				if file.GetDb().IsHostExist(tmpHost) {
					s.AjaxErr("host has exist")
					return
				}
			}
			if client, err := s.getClientOrCreateLocalhost(clientId); err != nil {
				s.AjaxErr("modified error,the client is not exist")
			} else {
				h.Client = client
			}
			h.Host = host
			h.Target = &file.Target{TargetStr: target}
			h.HeaderChange = s.getEscapeString("header")
			h.HostChange = s.getEscapeString("hostchange")
			h.Remark = s.getEscapeString("remark")
			h.Location = s.getEscapeString("location")
			h.Scheme = s.getEscapeString("scheme")
			if v := s.GetString("cert_id"); v != "" {
				h.CertId, _ = strconv.Atoi(v)
			}
			h.KeyFilePath = s.getEscapeString("key_file_path")
			h.CertFilePath = s.getEscapeString("cert_file_path")
			h.PathRewrite = s.getEscapeString("path_rewrite")
			h.RedirectURL = s.getEscapeString("redirect_url")

			// 判断是否为本机客户端，如果是则自动设置LocalProxy为true
			localProxy := s.GetBoolNoErr("local_proxy")
			if clientId == common.LOCALHOST_CLIENT_ID {
				localProxy = true
			}
			h.Target.LocalProxy = localProxy
			h.AutoHttps = s.GetBoolNoErr("AutoHttps")
			h.BypassGlobalPassword = s.GetBoolNoErr("bypass_global_password")
			s.applyHostSecurityFields(h)
			file.GetDb().JsonDb.StoreHostToJsonFile()
			s.auditLog("host.edit", fmt.Sprintf("#%d", h.Id), "修改主机 "+h.Host)
		}
		s.AjaxOk("modified success")
	}
}

func (s *IndexController) ToggleBypassStatus() {
	id := s.GetIntNoErr("id")
	newStatus := s.GetBoolNoErr("status")

	if t, err := file.GetDb().GetTask(id); err != nil {
		logs.Warn("ToggleBypassStatus failed: Task %d not found, error: %v", id, err)
		s.AjaxErr("任务不存在")
		return
	} else {
		t.BypassGlobalPassword = newStatus
		if err := file.GetDb().UpdateTask(t); err != nil {
			logs.Error("ToggleBypassStatus failed: Error updating task %d, error: %v", id, err)
			s.AjaxErr("更新失败: " + err.Error())
			return
		}
		logs.Info("Tunnel %d BypassGlobalPassword status updated to %v", id, newStatus)
		s.AjaxOk("更新成功")
	}
}

// 新增：切换域名记录免验证状态
func (s *IndexController) ToggleHostBypassStatus() {
	id := s.GetIntNoErr("id")
	newStatus := s.GetBoolNoErr("status")

	if h, err := file.GetDb().GetHostById(id); err != nil {
		logs.Warn("ToggleHostBypassStatus failed: Host %d not found, error: %v", id, err)
		s.AjaxErr("域名记录不存在")
		return
	} else {
		h.BypassGlobalPassword = newStatus
		// 保存对 Host 记录的更改
		file.GetDb().JsonDb.StoreHostToJsonFile() // 确保更改被持久化
		logs.Info("Host %d BypassGlobalPassword status updated to %v", id, newStatus)
		s.AjaxOk("更新成功")
	}
}

// applyHostSecurityFields 读取主机级安全响应头与访问控制表单字段。
func (s *IndexController) applyHostSecurityFields(h *file.Host) {
	h.SecurityHeaders = strings.TrimSpace(s.GetString("security_headers"))
	mode := s.GetIntNoErr("ip_acl_mode")
	if mode < 0 || mode > 2 {
		mode = 0
	}
	h.IPACLMode = mode
	h.IPACL = strings.TrimSpace(s.GetString("ip_acl"))
	h.DenyUA = strings.TrimSpace(s.GetString("deny_ua"))
	h.RefererWhitelist = strings.TrimSpace(s.GetString("referer_whitelist"))
	h.RefererCheckEmpty = s.GetBoolNoErr("referer_check_empty")
	qps := s.GetIntNoErr("rate_limit_qps")
	if qps < 0 {
		qps = 0
	}
	if qps > 100000 {
		qps = 100000
	}
	h.RateLimitQPS = qps
	h.EnableHTTP2 = s.GetBoolNoErr("enable_http2")
}

// BatchHost 批量操作域名主机：enable/disable/bind_cert/unbind_cert/set_target/delete
func (s *IndexController) BatchHost() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	action := strings.TrimSpace(s.GetString("action"))
	ids := make([]int, 0)
	for _, part := range strings.Split(s.GetString("ids"), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n > 0 {
			ids = append(ids, n)
		}
	}
	if len(ids) == 0 {
		s.AjaxErr("请先选择要操作的主机")
		return
	}
	changed := 0
	skipped := 0
	switch action {
	case "enable", "disable":
		for _, id := range ids {
			h, err := file.GetDb().GetHostById(id)
			if err != nil || h == nil {
				skipped++
				continue
			}
			h.IsClose = action == "disable"
			changed++
		}
		if changed > 0 {
			file.GetDb().JsonDb.StoreHostToJsonFile()
		}
	case "bind_cert", "unbind_cert":
		certId := 0
		if action == "bind_cert" {
			certId = s.GetIntNoErr("cert_id")
			if certId <= 0 {
				s.AjaxErr("请选择要绑定的证书")
				return
			}
			if _, ok := certmgr.GetManager().GetCert(certId); !ok {
				s.AjaxErr("证书不存在")
				return
			}
		}
		for _, id := range ids {
			h, err := file.GetDb().GetHostById(id)
			if err != nil || h == nil {
				skipped++
				continue
			}
			h.CertId = certId
			changed++
		}
		if changed > 0 {
			file.GetDb().JsonDb.StoreHostToJsonFile()
		}
	case "set_target":
		target := strings.TrimSpace(s.GetString("target"))
		if target == "" {
			s.AjaxErr("target is required")
			return
		}
		for _, id := range ids {
			h, err := file.GetDb().GetHostById(id)
			if err != nil || h == nil {
				skipped++
				continue
			}
			if h.Target == nil {
				h.Target = &file.Target{}
			}
			h.Target.TargetStr = target
			changed++
		}
		if changed > 0 {
			file.GetDb().JsonDb.StoreHostToJsonFile()
		}
	case "delete":
		for _, id := range ids {
			if _, err := file.GetDb().GetHostById(id); err != nil {
				skipped++
				continue
			}
			if err := file.GetDb().DelHost(id); err == nil {
				changed++
			} else {
				skipped++
			}
		}
	default:
		s.AjaxErr("不支持的批量操作: " + action)
		return
	}
	s.auditLog("host.batch", action, fmt.Sprintf("批量操作 %d 台主机（成功 %d，跳过 %d）", len(ids), changed, skipped))
	s.Data["json"] = map[string]interface{}{
		"status":  1,
		"msg":     fmt.Sprintf("操作完成：成功 %d 条，跳过 %d 条", changed, skipped),
		"changed": changed,
		"skipped": skipped,
	}
	s.ServeJSON()
}

// CopyHost 复制一条主机记录到新的域名
func (s *IndexController) CopyHost() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	src, err := file.GetDb().GetHostById(id)
	if err != nil || src == nil {
		s.AjaxErr("源主机不存在")
		return
	}
	newHost := strings.TrimSpace(s.GetString("host"))
	target := src.Target.TargetStr
	if msg := validateHostInput(newHost, target); msg != "" {
		s.AjaxErr(msg)
		return
	}
	h := &file.Host{
		Host:                 newHost,
		HostChange:           src.HostChange,
		HeaderChange:         src.HeaderChange,
		Location:             src.Location,
		Remark:               src.Remark,
		Scheme:               src.Scheme,
		CertId:               src.CertId,
		CertFilePath:         src.CertFilePath,
		KeyFilePath:          src.KeyFilePath,
		AutoHttps:            src.AutoHttps,
		PathRewrite:          src.PathRewrite,
		RedirectURL:          src.RedirectURL,
		SecurityHeaders:      src.SecurityHeaders,
		IPACLMode:            src.IPACLMode,
		IPACL:                src.IPACL,
		DenyUA:               src.DenyUA,
		RefererWhitelist:     src.RefererWhitelist,
		RefererCheckEmpty:    src.RefererCheckEmpty,
		RateLimitQPS:         src.RateLimitQPS,
		EnableHTTP2:          src.EnableHTTP2,
		BypassGlobalPassword: src.BypassGlobalPassword,
		Client:               src.Client,
		Target:               &file.Target{TargetStr: src.Target.TargetStr, LocalProxy: src.Target.LocalProxy},
		Flow:                 &file.Flow{},
	}
	if err := file.GetDb().NewHost(h); err != nil {
		s.AjaxErr("复制失败: " + err.Error())
		return
	}
	s.auditLog("host.copy", fmt.Sprintf("#%d", h.Id), "从 #"+strconv.Itoa(id)+" 复制到 "+newHost)
	s.AjaxOkWithId("复制成功", h.Id)
}

// HostHeaderPresets 返回可选的安全响应头模板，供主机编辑页一键填入。
func (s *IndexController) HostHeaderPresets() {
	if s.denyIfNotAdminJSON() {
		return
	}
	s.Data["json"] = map[string]interface{}{"status": 1, "data": hostguard.SecurityHeaderPresets}
	s.ServeJSON()
}
