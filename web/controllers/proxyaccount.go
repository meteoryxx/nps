package controllers

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/proxyauth"
	"ehang.io/nps/server/proxy"
	"github.com/astaxie/beego"
)

// ProxyAccountController 代理账号统一管理：汇总所有 socks5 / httpProxy / mixProxy 隧道的账号。
type ProxyAccountController struct {
	BaseController
}

// isProxyMode 判断隧道模式是否可以配置代理账号。
func isProxyMode(mode string) bool {
	switch mode {
	case "socks5", "httpProxy", "mixProxy":
		return true
	}
	return false
}

// proxyTunnelBrief 汇总隧道展示信息。
func proxyTunnelBrief(t *file.Tunnel) map[string]interface{} {
	clientId := 0
	if t.Client != nil {
		clientId = t.Client.Id
	}
	return map[string]interface{}{
		"id":               t.Id,
		"exists":           true,
		"mode":             t.Mode,
		"port":             t.Port,
		"remark":           t.Remark,
		"client_id":        clientId,
		"is_server_egress": t.Client != nil && t.Client.Id == common.LOCALHOST_CLIENT_ID,
		"require_auth":     proxy.RequireAccountAuth(t),
		"run_status":       tunnelRunning(t.Id),
	}
}

// proxyTunnelBriefOf 按 ID 取隧道展示信息；隧道已不存在（孤儿账号）时 exists=false。
func proxyTunnelBriefOf(id int) map[string]interface{} {
	t, err := file.GetDb().GetTask(id)
	if err != nil || t == nil {
		return map[string]interface{}{"id": id, "exists": false}
	}
	return proxyTunnelBrief(t)
}

// proxyTunnelOptions 列出可配置账号的代理隧道（按 ID 升序）。
func proxyTunnelOptions() []map[string]interface{} {
	out := make([]map[string]interface{}, 0, 8)
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		t, ok := value.(*file.Tunnel)
		if !ok || t == nil || !isProxyMode(t.Mode) {
			return true
		}
		out = append(out, proxyTunnelBrief(t))
		return true
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i]["id"].(int) < out[j]["id"].(int)
	})
	return out
}

func termLabel(term string) string {
	if term == proxyauth.TermShort {
		return "短期"
	}
	return "长期"
}

// Index 代理账号统一管理页
func (s *ProxyAccountController) Index() {
	if !s.IsAdmin() {
		s.Redirect(beego.AppConfig.String("web_base_url")+"/index/index", 302)
		return
	}
	s.Data["menu"] = "proxyaccount"
	s.SetInfo("proxyaccount")
	s.display("proxyaccount/index")
}

// List 返回全部代理账号（含所属隧道信息）与可选隧道列表
func (s *ProxyAccountController) List() {
	if s.denyIfNotAdminJSON() {
		return
	}
	views := proxyauth.GetManager().List()
	rows := make([]map[string]interface{}, 0, len(views))
	for _, a := range views {
		rows = append(rows, map[string]interface{}{
			"id":         a.Id,
			"tunnel_id":  a.TunnelId,
			"username":   a.Username,
			"term":       a.Term,
			"expire_at":  a.ExpireAt,
			"expired":    a.Expired,
			"enabled":    a.Enabled,
			"flow_limit": a.FlowLimit,
			"flow_in":    a.FlowIn,
			"flow_out":   a.FlowOut,
			"max_conn":   a.MaxConn,
			"qps":        a.QPS,
			"remark":     a.Remark,
			"created_at": a.CreatedAt,
			"now_conn":   a.NowConn,
			"total_conn": a.TotalConn,
			"rejected":   a.Rejected,
			"tunnel":     proxyTunnelBriefOf(a.TunnelId),
		})
	}
	s.Data["json"] = map[string]interface{}{"status": 1, "data": map[string]interface{}{
		"accounts": rows,
		"tunnels":  proxyTunnelOptions(),
		"now":      time.Now().Unix(),
	}}
	s.ServeJSON()
}

// expireAt 解析到期时间：优先 expire_at（Unix 秒），其次 expire_days（相对天数）。
func (s *ProxyAccountController) expireAt() (int64, error) {
	if raw := strings.TrimSpace(s.GetString("expire_at")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return 0, errors.New("到期时间格式错误（需要 Unix 秒）")
		}
		return v, nil
	}
	if raw := strings.TrimSpace(s.GetString("expire_days")); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 0 {
			return 0, errors.New("有效期天数格式错误")
		}
		if days == 0 {
			return 0, nil
		}
		return time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix(), nil
	}
	return 0, nil
}

// Save 新增或修改代理账号（编辑时不允许跨隧道移动）
func (s *ProxyAccountController) Save() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	mgr := proxyauth.GetManager()
	id := s.GetIntNoErr("id")

	expireAt, err := s.expireAt()
	if err != nil {
		s.AjaxErr(err.Error())
		return
	}
	flowLimit := int64(0)
	if raw := strings.TrimSpace(s.GetString("flow_limit")); raw != "" {
		v, ferr := strconv.ParseInt(raw, 10, 64)
		if ferr != nil || v < 0 {
			s.AjaxErr("流量配额格式错误（需要非负整数，单位字节）")
			return
		}
		flowLimit = v
	}

	in := proxyauth.Input{
		Id:        id,
		TunnelId:  s.GetIntNoErr("tunnel_id"),
		Username:  strings.TrimSpace(s.GetString("username")),
		Password:  s.GetString("password"),
		Enabled:   s.GetBoolNoErr("enabled", true),
		ExpireAt:  expireAt,
		FlowLimit: flowLimit,
		MaxConn:   s.GetIntNoErr("max_conn"),
		QPS:       s.GetIntNoErr("qps"),
		Remark:    strings.TrimSpace(s.GetString("remark")),
		Term:      strings.TrimSpace(s.GetString("term")),
	}

	if id > 0 {
		cur, gerr := mgr.Get(id)
		if gerr != nil {
			s.AjaxErr("账号不存在")
			return
		}
		// 账号创建后不允许跨隧道移动
		in.TunnelId = cur.TunnelId
		if !s.formProvided("enabled") {
			in.Enabled = cur.Enabled
		}
	} else {
		t, terr := file.GetDb().GetTask(in.TunnelId)
		if terr != nil || t == nil {
			s.AjaxErr("隧道不存在")
			return
		}
		if !isProxyMode(t.Mode) {
			s.AjaxErr("只有 socks5 / httpProxy / mixProxy 隧道可以配置代理账号")
			return
		}
	}

	v, err := mgr.Save(in)
	if err != nil {
		s.AjaxErr(err.Error())
		return
	}
	action := "proxy.account.create"
	if id > 0 {
		action = "proxy.account.update"
	}
	s.auditLog(action, "account:"+strconv.Itoa(v.Id),
		fmt.Sprintf("隧道 %d 账号 %s（%s）", v.TunnelId, v.Username, termLabel(v.Term)))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "保存成功", "data": v}
	s.ServeJSON()
}

// Toggle 启用/停用代理账号（不做期限与到期校验）
func (s *ProxyAccountController) Toggle() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	enabled := s.GetBoolNoErr("enabled")
	v, err := proxyauth.GetManager().SetEnabled(id, enabled)
	if err != nil {
		s.AjaxErr(err.Error())
		return
	}
	state := "停用"
	if v.Enabled {
		state = "启用"
	}
	s.auditLog("proxy.account.toggle", "account:"+strconv.Itoa(v.Id),
		fmt.Sprintf("隧道 %d 账号 %s %s", v.TunnelId, v.Username, state))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "已" + state, "data": v}
	s.ServeJSON()
}

// Delete 删除代理账号
func (s *ProxyAccountController) Delete() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	mgr := proxyauth.GetManager()
	id := s.GetIntNoErr("id")
	cur, err := mgr.Get(id)
	if err != nil {
		s.AjaxErr(err.Error())
		return
	}
	if err := mgr.Delete(id); err != nil {
		s.AjaxErr(err.Error())
		return
	}
	s.auditLog("proxy.account.delete", "account:"+strconv.Itoa(id),
		fmt.Sprintf("删除隧道 %d 的账号 %s", cur.TunnelId, cur.Username))
	s.AjaxOk("已删除")
}
