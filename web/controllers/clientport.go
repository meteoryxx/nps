package controllers

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/proxyauth"
	"ehang.io/nps/server"
	"ehang.io/nps/server/proxy"
	"ehang.io/nps/server/tool"
	"github.com/astaxie/beego"
)

// tunnelModes 是页面上可以切换的隧道类型。
var tunnelModes = []string{"tcp", "udp", "socks5", "httpProxy", "mixProxy", "secret", "p2p", "file"}

// ClientPortController 客户端端口对照表：左客户端、右端口，支持行内直接改类型与端口。
type ClientPortController struct {
	BaseController
}

// tunnelRunning 判断隧道当前是否在运行（RunList 里存在即运行中）。
func tunnelRunning(id int) bool {
	_, ok := server.RunList.Load(id)
	return ok
}

// tunnelTarget 取隧道目标地址。
func tunnelTarget(t *file.Tunnel) string {
	if t == nil || t.Target == nil {
		return ""
	}
	return t.Target.TargetStr
}

// tunnelRow 组装单条隧道的展示数据。
func tunnelRow(t *file.Tunnel) map[string]interface{} {
	clientId := 0
	clientRemark := ""
	isConnect := false
	clientStatus := false
	if t.Client != nil {
		clientId = t.Client.Id
		clientRemark = t.Client.Remark
		isConnect = t.Client.IsConnect
		clientStatus = t.Client.Status
	}
	return map[string]interface{}{
		"id":               t.Id,
		"mode":             t.Mode,
		"port":             t.Port,
		"remark":           t.Remark,
		"target":           tunnelTarget(t),
		"server_ip":        t.ServerIp,
		"status":           t.Status,
		"running":          tunnelRunning(t.Id),
		"proxy_accounts":   proxyauth.GetManager().CountByTunnel(t.Id),
		"is_server_egress": t.Client != nil && t.Client.Id == common.LOCALHOST_CLIENT_ID,
		"client": map[string]interface{}{
			"id":         clientId,
			"remark":     clientRemark,
			"is_connect": isConnect,
			"status":     clientStatus,
		},
	}
}

// modeSwitchHint 把按类型校验的英文提示换成可操作的中文说明。
func modeSwitchHint(mode, msg string) string {
	switch mode {
	case "tcp", "udp":
		return "改成 " + mode + " 需要目标地址：请先在隧道编辑页填写目标地址"
	case "secret", "p2p":
		return "改成 " + mode + " 需要目标地址和密码：请先在隧道编辑页补全"
	case "file":
		return "改成 file 需要本地路径：请先在隧道编辑页填写本地路径"
	default:
		return "隧道类型无效（" + msg + "）"
	}
}

// ownPortKeys 是 nps 自身监听的 TCP 端口配置项，隧道不能占用。
var ownPortKeys = [][2]string{
	{"web_port", "Web 管理端口"},
	{"bridge_port", "桥接端口"},
	{"tls_bridge_port", "TLS 桥接端口"},
	{"http_proxy_port", "HTTP 代理端口"},
	{"https_proxy_port", "HTTPS 代理端口"},
}

// tunnelModeNoPort 判断该类型是否不监听独立端口。
func tunnelModeNoPort(mode string) bool {
	return mode == "secret" || mode == "p2p" || mode == "httpHostServer"
}

// portConflictMsg 检查端口是否与其它隧道或 nps 自身端口冲突；无冲突返回空串。
// 不能只靠绑定探测：web_host 只监听 127.0.0.1 时，0.0.0.0 探测会误判为可用。
func portConflictMsg(port, selfId int, mode string) string {
	if tunnelModeNoPort(mode) {
		return ""
	}
	newUdp := mode == "udp"
	conflict := ""
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		t, ok := value.(*file.Tunnel)
		if !ok || t == nil || t.Id == selfId || t.Port != port || tunnelModeNoPort(t.Mode) {
			return true
		}
		if (t.Mode == "udp") != newUdp {
			return true // TCP 与 UDP 可以共用端口
		}
		conflict = fmt.Sprintf("端口 %d 已被隧道 #%d（%s）使用", port, t.Id, t.Remark)
		return false
	})
	if conflict != "" {
		return conflict
	}
	if newUdp {
		return ""
	}
	for _, kv := range ownPortKeys {
		if p, err := beego.AppConfig.Int(kv[0]); err == nil && p == port {
			return fmt.Sprintf("端口 %d 是 nps 自身的%s，不能占用", port, kv[1])
		}
	}
	return ""
}

// Index 客户端端口对照表页面
func (s *ClientPortController) Index() {
	if !s.IsAdmin() {
		s.Redirect(beego.AppConfig.String("web_base_url")+"/index/index", 302)
		return
	}
	s.Data["menu"] = "clientport"
	s.SetInfo("clientport")
	s.display("clientport/index")
}

// List 返回全部隧道（不含内部 httpHostServer）与客户端筛选项
func (s *ClientPortController) List() {
	if s.denyIfNotAdminJSON() {
		return
	}
	rows := make([]map[string]interface{}, 0, 32)
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		t, ok := value.(*file.Tunnel)
		if !ok || t == nil || t.Mode == "httpHostServer" {
			return true
		}
		rows = append(rows, tunnelRow(t))
		return true
	})
	clientID := func(r map[string]interface{}) int {
		return r["client"].(map[string]interface{})["id"].(int)
	}
	sort.Slice(rows, func(i, j int) bool {
		ci, cj := clientID(rows[i]), clientID(rows[j])
		if ci != cj {
			return ci < cj
		}
		pi, pj := rows[i]["port"].(int), rows[j]["port"].(int)
		if pi != pj {
			return pi < pj
		}
		return rows[i]["id"].(int) < rows[j]["id"].(int)
	})

	seen := make(map[int]bool, 16)
	clients := make([]map[string]interface{}, 0, 16)
	for _, r := range rows {
		c := r["client"].(map[string]interface{})
		id := c["id"].(int)
		if seen[id] {
			continue
		}
		seen[id] = true
		clients = append(clients, c)
	}

	s.Data["json"] = map[string]interface{}{"status": 1, "data": map[string]interface{}{
		"tunnels": rows,
		"clients": clients,
		"modes":   tunnelModes,
	}}
	s.ServeJSON()
}

// Update 行内修改隧道类型与端口（其余配置保持不变）；运行中的隧道会重启生效
func (s *ClientPortController) Update() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	t, err := file.GetDb().GetTask(id)
	if err != nil || t == nil {
		s.AjaxErr("隧道不存在")
		return
	}

	oldMode, oldPort := t.Mode, t.Port
	newMode := strings.TrimSpace(s.GetString("type"))
	if newMode == "" {
		newMode = oldMode
	}
	newPort := oldPort
	if s.formProvided("port") {
		newPort = s.GetIntNoErr("port", oldPort)
	}
	if newMode == oldMode && newPort == oldPort {
		s.AjaxErr("没有需要保存的改动")
		return
	}

	// 按新类型校验必填项（沿用现有目标、密码与本地路径）
	if msg := validateTunnelInput(newMode, tunnelTarget(t), t.Password, t.LocalPath); msg != "" {
		s.AjaxErr(modeSwitchHint(newMode, msg))
		return
	}

	// 服务端出网代理改成代理类型时必须已有代理账号（与启动校验一致），先拒绝避免改完起不来
	t.Mode = newMode
	authErr := proxy.EnsureAccountAuth(t)
	t.Mode = oldMode
	if authErr != nil {
		s.AjaxErr(authErr.Error())
		return
	}

	if newPort != oldPort && newMode != "secret" && newMode != "p2p" {
		if newPort <= 0 || newPort > 65535 {
			s.AjaxErr("端口需在 1-65535 之间")
			return
		}
		if msg := portConflictMsg(newPort, id, newMode); msg != "" {
			s.AjaxErr(msg)
			return
		}
		if !tool.TestServerPort(newPort, newMode) {
			s.AjaxErr("端口无法使用：可能已被占用，或不在 nps.conf 的 allow_ports 范围内")
			return
		}
	}

	wasRunning := tunnelRunning(id)
	if wasRunning {
		_ = server.StopServer(id)
	}
	t.Mode = newMode
	t.Port = newPort
	_ = file.GetDb().UpdateTask(t)

	if wasRunning {
		if serr := server.StartTask(id); serr != nil {
			s.auditLog("tunnel.inline.update", "tunnel:"+strconv.Itoa(id),
				fmt.Sprintf("端口 %d→%d，类型 %s→%s（启动失败：%s）", oldPort, newPort, oldMode, newMode, serr.Error()))
			s.AjaxErr("已保存但启动失败：" + serr.Error())
			return
		}
	}

	s.auditLog("tunnel.inline.update", "tunnel:"+strconv.Itoa(id),
		fmt.Sprintf("端口 %d→%d，类型 %s→%s", oldPort, newPort, oldMode, newMode))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "已保存", "data": tunnelRow(t)}
	s.ServeJSON()
}
