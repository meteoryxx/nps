package controllers

import (
	"strconv"

	"ehang.io/nps/lib/proxyauth"
	"ehang.io/nps/lib/stats"
	"github.com/astaxie/beego"
)

// StatsController 主机访问统计（请求数、状态码分布、流量、Top IP、分时曲线）
type StatsController struct {
	BaseController
}

func (s *StatsController) Index() {
	if !s.IsAdmin() {
		s.Redirect(beego.AppConfig.String("web_base_url")+"/index/index", 302)
		return
	}
	s.Data["menu"] = "stats"
	s.SetInfo("stats")
	s.display("stats/index")
}

// Snapshot 返回按主机聚合的访问统计
func (s *StatsController) Snapshot() {
	if s.denyIfNotAdminJSON() {
		return
	}
	mgr := stats.GetManager()
	s.Data["json"] = map[string]interface{}{
		"status": 1,
		"data": map[string]interface{}{
			"hosts":  mgr.Snapshot(),
			"totals": mgr.Totals(),
			"now":    nowUnix(),
		},
	}
	s.ServeJSON()
}

// Proxy 返回代理账号与 Top 目标统计（按隧道聚合）
func (s *StatsController) Proxy() {
	if s.denyIfNotAdminJSON() {
		return
	}
	mgr := proxyauth.GetManager()
	accounts := mgr.List()
	targets := make(map[string][]proxyauth.TargetStat)
	seen := make(map[int]bool)
	for _, a := range accounts {
		if seen[a.TunnelId] {
			continue
		}
		seen[a.TunnelId] = true
		targets[strconv.Itoa(a.TunnelId)] = mgr.Targets(a.TunnelId, 20)
	}
	s.Data["json"] = map[string]interface{}{
		"status": 1,
		"data": map[string]interface{}{
			"accounts": accounts,
			"targets":  targets,
			"now":      nowUnix(),
		},
	}
	s.ServeJSON()
}

// Reset 清空访问统计
func (s *StatsController) Reset() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	stats.GetManager().Reset()
	s.auditLog("stats.reset", "stats", "清空访问统计")
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "访问统计已清空"}
	s.ServeJSON()
}
