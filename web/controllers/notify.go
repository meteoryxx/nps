package controllers

import (
	"encoding/json"
	"strconv"
	"strings"

	"ehang.io/nps/lib/notify"
	"github.com/astaxie/beego"
)

// NotifyController 消息提醒配置（PushPlus + Webhook）、测试发送与发送历史
type NotifyController struct {
	BaseController
}

// Index 渲染消息提醒页面
func (s *NotifyController) Index() {
	if !s.IsAdmin() {
		s.Redirect(beego.AppConfig.String("web_base_url")+"/index/index", 302)
		return
	}
	s.Data["menu"] = "notify"
	s.SetInfo("notify")
	s.display("notify/index")
}

// Config 返回当前通知配置与发送历史
func (s *NotifyController) Config() {
	if s.denyIfNotAdminJSON() {
		return
	}
	mgr := notify.GetManager()
	s.Data["json"] = map[string]interface{}{
		"status": 1,
		"data": map[string]interface{}{
			"config":  mgr.GetConfig(),
			"history": mgr.History(),
		},
	}
	s.ServeJSON()
}

func parseEventSet(cfg notify.Events, list string) notify.Events {
	enabled := make(map[string]bool)
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			enabled[part] = true
		}
	}
	return notify.Events{
		CertIssued:    enabled[notify.EventCertIssued],
		CertFailed:    enabled[notify.EventCertFailed],
		CertExpire:    enabled[notify.EventCertExpire],
		CertDeploy:    enabled[notify.EventCertDeploy],
		ClientOnline:  enabled[notify.EventClientOnline],
		ClientOffline: enabled[notify.EventClientOffline],
		FlowLimit:     enabled[notify.EventFlowLimit],
	}
}

func parseDaysList(raw string) []int {
	out := make([]int, 0)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n > 0 && n <= 365 {
			out = append(out, n)
		}
	}
	return out
}

// Save 保存通知配置
func (s *NotifyController) Save() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	mgr := notify.GetManager()
	cur := mgr.GetConfig()
	events := cur.Events
	if s.GetString("events_set") == "1" {
		events = parseEventSet(cur.Events, s.GetString("events"))
	}
	days := cur.CertExpireDays
	if _, ok := s.Ctx.Request.Form["cert_expire_days"]; ok {
		days = parseDaysList(s.GetString("cert_expire_days"))
	}
	webhooks := cur.Webhooks
	if raw := strings.TrimSpace(s.GetString("webhooks")); raw != "" {
		var whs []notify.Webhook
		if err := json.Unmarshal([]byte(raw), &whs); err != nil {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "Webhook 配置格式错误: " + err.Error()}
			s.ServeJSON()
			return
		}
		webhooks = whs
	} else if s.GetString("webhooks_set") == "1" {
		webhooks = nil
	}
	cfg := notify.Config{
		Enabled:          s.GetBoolNoErr("enabled"),
		PushPlusToken:    strings.TrimSpace(s.GetString("pushplus_token")),
		PushPlusTopic:    strings.TrimSpace(s.GetString("pushplus_topic")),
		PushPlusTemplate: strings.TrimSpace(s.GetString("pushplus_template")),
		PushPlusChannel:  strings.TrimSpace(s.GetString("pushplus_channel")),
		TitlePrefix:      strings.TrimSpace(s.GetString("title_prefix")),
		Events:           events,
		CertExpireDays:   days,
		Webhooks:         webhooks,
	}
	saved, err := mgr.SaveConfig(cfg)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("notify.save", "notify", "保存消息提醒配置（PushPlus/Webhook/事件订阅）")
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "设置已保存", "data": saved}
	s.ServeJSON()
}

// Test 发送一条测试消息（不受总开关限制）
func (s *NotifyController) Test() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	msg, err := notify.GetManager().TestSend()
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "发送失败: " + err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("notify.test", "notify", "测试发送消息")
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": msg}
	s.ServeJSON()
}

// History 返回发送历史
func (s *NotifyController) History() {
	if s.denyIfNotAdminJSON() {
		return
	}
	s.Data["json"] = map[string]interface{}{"status": 1, "data": notify.GetManager().History()}
	s.ServeJSON()
}

// Clear 清空发送历史
func (s *NotifyController) Clear() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	notify.GetManager().ClearHistory()
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "发送历史已清空"}
	s.ServeJSON()
}
