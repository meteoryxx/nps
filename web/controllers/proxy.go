package controllers

import (
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/proxyauth"
	"ehang.io/nps/server"
	"ehang.io/nps/server/proxy"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/logs"
)

// proxyAccountForm 是页面/接口提交的单个代理账号。
type proxyAccountForm struct {
	Id        int    `json:"id"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Enabled   bool   `json:"enabled"`
	ExpireAt  int64  `json:"expire_at"`
	FlowLimit int64  `json:"flow_limit"`
	MaxConn   int    `json:"max_conn"`
	QPS       int    `json:"qps"`
	Remark    string `json:"remark"`
	Term      string `json:"term"` // long / short，留空按到期时间推断
}

// proxyAccountsFromForm 解析表单里的代理账号 JSON：支持账号数组，也兼容单个账号对象。
func proxyAccountsFromForm(raw string) ([]proxyAccountForm, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var forms []proxyAccountForm
	if err := json.Unmarshal([]byte(raw), &forms); err == nil {
		return forms, nil
	}
	var one proxyAccountForm
	if err := json.Unmarshal([]byte(raw), &one); err != nil {
		return nil, errors.New("代理账号格式错误：" + err.Error())
	}
	if one.Username == "" {
		return nil, errors.New("代理账号格式错误")
	}
	return []proxyAccountForm{one}, nil
}

func accountBelongsToTunnel(mgr *proxyauth.Manager, accountId, tunnelId int) bool {
	for _, v := range mgr.ListByTunnel(tunnelId) {
		if v.Id == accountId {
			return true
		}
	}
	return false
}

func formToInput(f proxyAccountForm, tunnelId int) proxyauth.Input {
	return proxyauth.Input{
		Id:        f.Id,
		TunnelId:  tunnelId,
		Username:  f.Username,
		Password:  f.Password,
		Enabled:   f.Enabled,
		ExpireAt:  f.ExpireAt,
		FlowLimit: f.FlowLimit,
		MaxConn:   f.MaxConn,
		QPS:       f.QPS,
		Remark:    f.Remark,
		Term:      f.Term,
	}
}

// syncProxyAccounts 按表单内容同步隧道下的代理账号（新增/修改/删除），返回同步后的账号数。
func syncProxyAccounts(tunnelId int, raw string) (int, error) {
	mgr := proxyauth.GetManager()
	forms, err := proxyAccountsFromForm(raw)
	if err != nil {
		return 0, err
	}
	existing := mgr.ListByTunnel(tunnelId)
	keep := make(map[int]bool, len(forms))
	for _, f := range forms {
		in := formToInput(f, tunnelId)
		// 只允许改本隧道下的账号，防止跨隧道越权
		if in.Id > 0 && !accountBelongsToTunnel(mgr, in.Id, tunnelId) {
			in.Id = 0
		}
		v, err := mgr.Save(in)
		if err != nil {
			return 0, err
		}
		keep[v.Id] = true
	}
	for _, e := range existing {
		if !keep[e.Id] {
			if err := mgr.Delete(e.Id); err != nil {
				return 0, err
			}
		}
	}
	return len(forms), nil
}

// rollbackNewTunnel 新建隧道启动失败时回滚：删除刚创建的隧道记录与它的代理账号，
// 避免列表里留下无法启动的「幽灵隧道」（例如服务端出网代理没配账号）。
func rollbackNewTunnel(id int) {
	if id <= 0 {
		return
	}
	if err := server.DelTask(id); err != nil {
		logs.Warn("rollback tunnel %d error: %v", id, err)
	}
	if err := proxyauth.GetManager().DeleteByTunnel(id); err != nil {
		logs.Warn("rollback proxy accounts of tunnel %d error: %v", id, err)
	}
}

// applyProxyFields 读取隧道级代理策略字段（来源 IP 白名单、是否放开内网目标）。
func (s *IndexController) applyProxyFields(t *file.Tunnel) {
	t.ProxyIPWhitelist = strings.TrimSpace(s.GetString("proxy_ip_whitelist"))
	t.ProxyAllowPrivate = s.GetBoolNoErr("proxy_allow_private")
}

// proxyAccountsJSON 供编辑页初始化账号表格使用。
func proxyAccountsJSON(tunnelId int) string {
	b, err := json.Marshal(proxyauth.GetManager().ListByTunnel(tunnelId))
	if err != nil {
		return "[]"
	}
	return string(b)
}

// proxyAddressFor 计算对外展示的代理地址（requestHost 为当前请求的 Host 头）。
func proxyAddressFor(requestHost string, t *file.Tunnel) string {
	host := strings.TrimSpace(t.ServerIp)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = common.GetIpByAddr(requestHost)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(t.Port))
}

func proxyExamples(mode, addr string) []map[string]string {
	out := make([]map[string]string, 0, 3)
	if mode == "socks5" || mode == "mixProxy" {
		out = append(out, map[string]string{
			"title": "curl（SOCKS5，域名交由代理解析）",
			"cmd":   "curl -x socks5h://<账号>:<密码>@" + addr + " https://example.com",
		})
	}
	if mode == "httpProxy" || mode == "mixProxy" {
		out = append(out, map[string]string{
			"title": "curl（HTTP 代理）",
			"cmd":   "curl -x http://<账号>:<密码>@" + addr + " https://example.com",
		})
		out = append(out, map[string]string{
			"title": "环境变量",
			"cmd":   "export http_proxy=http://<账号>:<密码>@" + addr + " https_proxy=http://<账号>:<密码>@" + addr,
		})
	}
	return out
}

// buildProxyInfo 汇总代理隧道的连接信息、账号与目标统计。
func buildProxyInfo(t *file.Tunnel, addr string) map[string]interface{} {
	mgr := proxyauth.GetManager()
	return map[string]interface{}{
		"id":               t.Id,
		"mode":             t.Mode,
		"port":             t.Port,
		"remark":           t.Remark,
		"address":          addr,
		"is_server_egress": t.Client != nil && t.Client.Id == common.LOCALHOST_CLIENT_ID,
		"require_auth":     proxy.RequireAccountAuth(t),
		"ip_whitelist":     t.ProxyIPWhitelist,
		"allow_private":    t.ProxyAllowPrivate,
		"accounts":         mgr.ListByTunnel(t.Id),
		"targets":          mgr.Targets(t.Id, 20),
		"examples":         proxyExamples(t.Mode, addr),
		"pac_url":          beego.AppConfig.String("web_base_url") + "/index/proxypac?id=" + strconv.Itoa(t.Id),
	}
}

// Proxy 代理连接信息页（账号、流量、Top 目标、连接示例、PAC）
func (s *IndexController) Proxy() {
	id := s.GetIntNoErr("id")
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		s.error()
		return
	}
	s.Data["t"] = t
	s.Data["info"] = buildProxyInfo(t, proxyAddressFor(s.Ctx.Request.Host, t))
	s.SetInfo("proxy")
	s.display("index/proxy")
}

// ProxyInfo 返回代理隧道连接信息 JSON
func (s *IndexController) ProxyInfo() {
	if s.denyIfNotAdminJSON() {
		return
	}
	id := s.GetIntNoErr("id")
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		s.AjaxErr("隧道不存在")
		return
	}
	s.Data["json"] = map[string]interface{}{"status": 1, "data": buildProxyInfo(t, proxyAddressFor(s.Ctx.Request.Host, t))}
	s.ServeJSON()
}

// ProxyPac 下载该代理隧道的 PAC 文件
func (s *IndexController) ProxyPac() {
	if s.denyIfNotAdminJSON() {
		return
	}
	id := s.GetIntNoErr("id")
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		s.AjaxErr("隧道不存在")
		return
	}
	addr := proxyAddressFor(s.Ctx.Request.Host, t)
	var line string
	switch t.Mode {
	case "socks5":
		line = "SOCKS5 " + addr
	case "httpProxy":
		line = "PROXY " + addr
	default:
		line = "PROXY " + addr + "; SOCKS5 " + addr
	}
	pac := "function FindProxyForURL(url, host) {\n" +
		"    if (isPlainHostName(host) || host == \"localhost\" || shExpMatch(host, \"127.*\")) {\n" +
		"        return \"DIRECT\";\n" +
		"    }\n" +
		"    return \"" + line + "\";\n" +
		"}\n"
	s.Ctx.Output.Header("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
	s.Ctx.Output.Header("Content-Disposition", "attachment; filename=\"nps-proxy-"+strconv.Itoa(id)+".pac\"")
	s.Ctx.Output.Body([]byte(pac))
}

// ProxyAccounts 代理账号 JSON 接口：GET 列表；POST action=save|delete
func (s *IndexController) ProxyAccounts() {
	if s.denyIfNotAdminJSON() {
		return
	}
	mgr := proxyauth.GetManager()
	tunnelId := s.GetIntNoErr("id")
	if s.Ctx.Request.Method == "GET" {
		s.Data["json"] = map[string]interface{}{
			"status":  1,
			"rows":    mgr.ListByTunnel(tunnelId),
			"targets": mgr.Targets(tunnelId, 20),
		}
		s.ServeJSON()
		return
	}
	if !s.requirePost() {
		return
	}
	switch strings.ToLower(strings.TrimSpace(s.GetString("action"))) {
	case "save":
		forms, err := proxyAccountsFromForm(s.GetString("account"))
		if err != nil || len(forms) != 1 {
			s.AjaxErr("账号参数错误")
			return
		}
		in := formToInput(forms[0], tunnelId)
		if in.Id > 0 && !accountBelongsToTunnel(mgr, in.Id, tunnelId) {
			s.AjaxErr("账号不属于该隧道")
			return
		}
		v, err := mgr.Save(in)
		if err != nil {
			s.AjaxErr(err.Error())
			return
		}
		s.auditLog("proxy.account.save", "tunnel:"+strconv.Itoa(tunnelId), "保存代理账号 "+v.Username)
		s.Data["json"] = map[string]interface{}{"status": 1, "msg": "保存成功", "data": v}
		s.ServeJSON()
	case "delete":
		accountId := s.GetIntNoErr("account_id")
		if !accountBelongsToTunnel(mgr, accountId, tunnelId) {
			s.AjaxErr("账号不属于该隧道")
			return
		}
		if err := mgr.Delete(accountId); err != nil {
			s.AjaxErr(err.Error())
			return
		}
		s.auditLog("proxy.account.delete", "tunnel:"+strconv.Itoa(tunnelId), "删除代理账号 ID "+strconv.Itoa(accountId))
		s.AjaxOk("已删除")
	default:
		s.AjaxErr("未知操作")
	}
}
