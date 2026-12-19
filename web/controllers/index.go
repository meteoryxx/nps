package controllers

import (
	"strconv"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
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
	s.SetInfo("dashboard")
	s.display("index/index")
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
		if err := server.AddTask(t); err != nil {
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
			file.GetDb().UpdateTask(t)
			server.StopServer(t.Id)
			server.StartTask(t.Id)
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
			KeyFilePath:          s.getEscapeString("key_file_path"),
			CertFilePath:         s.getEscapeString("cert_file_path"),
			AutoHttps:            s.GetBoolNoErr("AutoHttps"),
			BypassGlobalPassword: s.GetBoolNoErr("bypass_global_password"),
			PathRewrite:          s.getEscapeString("path_rewrite"),
			RedirectURL:          s.getEscapeString("redirect_url"),
		}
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
			file.GetDb().JsonDb.StoreHostToJsonFile()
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
