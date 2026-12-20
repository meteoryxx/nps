package controllers

import (
	"html"
	"math"
	"strconv"
	"strings"
	"time"

	"ehang.io/nps/bridge"

	"ehang.io/nps/lib/apitoken"
	"ehang.io/nps/lib/audit"
	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/crypt"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/proxyauth"
	"ehang.io/nps/server"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/context"
)

type BaseController struct {
	beego.Controller
	controllerName string
	actionName     string
	apiAuth        bool
	tokenView      apitoken.View
}

// clientIPOf 返回真实连接来源 IP（不信任 X-Forwarded-For，避免伪造来源绕过 Token 的 IP 白名单）。
func clientIPOf(ctx *context.Context) string {
	return proxyauth.SourceIP(ctx.Request.RemoteAddr)
}

// isReadOnlyMethod 判断请求方法是否为只读方法（只读 Token 只允许这些方法）。
func isReadOnlyMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// formProvided 判断请求里是否带了该参数（用于「不传不改」的更新语义）。
func formProvided(ctx *context.Context, key string) bool {
	if ctx.Request.Form == nil {
		_ = ctx.Request.ParseForm()
	}
	if _, ok := ctx.Request.Form[key]; ok {
		return true
	}
	return ctx.Input.Query(key) != ""
}

// formProvided 判断请求里是否带了该参数。
func (s *BaseController) formProvided(key string) bool {
	return formProvided(s.Ctx, key)
}

// tryAPIToken 校验 API Token（X-API-Token 请求头或 api_token 查询参数）。
// 携带了无效、已过期或来源 IP 不在白名单内的 Token 时直接返回 401 并中止执行。
func (s *BaseController) tryAPIToken() bool {
	token := strings.TrimSpace(s.Ctx.Input.Header("X-API-Token"))
	if token == "" {
		token = strings.TrimSpace(s.GetString("api_token"))
	}
	if token == "" {
		return false
	}
	view, err := apitoken.GetManager().VerifyView(token, clientIPOf(s.Ctx))
	if err != nil {
		s.Ctx.Output.SetStatus(401)
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		s.StopRun()
		return false
	}
	s.tokenView = view
	return true
}

// IsAdmin 当前请求是否具备管理员权限（管理员会话 / 根口令签名 / API Token）。
func (s *BaseController) IsAdmin() bool {
	if s.apiAuth {
		return true
	}
	v := s.GetSession("isAdmin")
	if v == nil {
		return true
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return true
}

// denyIfNotAdminJSON 非管理员时返回 JSON 错误。
func (s *BaseController) denyIfNotAdminJSON() bool {
	if s.IsAdmin() {
		return false
	}
	s.Data["json"] = map[string]interface{}{"status": 0, "msg": "无权限：仅管理员可执行此操作"}
	s.ServeJSON()
	return true
}

// requirePost 仅允许 POST 请求。
func (s *BaseController) requirePost() bool {
	if s.Ctx.Request.Method == "POST" {
		return true
	}
	s.Data["json"] = map[string]interface{}{"status": 0, "msg": "仅支持 POST 请求"}
	s.ServeJSON()
	return false
}

func (s *BaseController) actorName() string {
	if s.apiAuth {
		if s.tokenView.Name != "" {
			return "api-token:" + s.tokenView.Name
		}
		return "api-token"
	}
	if u, ok := s.GetSession("username").(string); ok && u != "" {
		return u
	}
	return "admin"
}

// auditLog 记录一条操作审计日志。
func (s *BaseController) auditLog(action, target, detail string) {
	audit.GetLogger().Log(audit.Entry{
		Time:   time.Now().Unix(),
		Actor:  s.actorName(),
		Action: action,
		Target: target,
		Detail: detail,
		IP:     s.Ctx.Input.IP(),
	})
}

// 初始化参数
func (s *BaseController) Prepare() {
	s.Data["web_base_url"] = beego.AppConfig.String("web_base_url")
	controllerName, actionName := s.GetControllerAndAction()
	s.controllerName = strings.ToLower(controllerName[0 : len(controllerName)-10])
	s.actionName = strings.ToLower(actionName)

	// 新增：如果是根路径Root方法，直接返回，不做任何跳转
	if s.controllerName == "index" && s.actionName == "root" {
		return
	}

	// API Token 认证（X-API-Token 请求头或 api_token 查询参数）
	s.apiAuth = s.tryAPIToken()
	if s.apiAuth {
		s.Data["isAdmin"] = true
		s.Data["api_auth"] = true
		// 只读 Token 只能调用查询接口
		if s.tokenView.IsReadOnly() && !isReadOnlyMethod(s.Ctx.Request.Method) {
			s.Ctx.Output.SetStatus(403)
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": apitoken.ErrTokenReadOnly.Error()}
			s.ServeJSON()
			s.StopRun()
			return
		}
	} else {
		// web api verify
		// param 1 is md5(authKey+Current timestamp)
		// param 2 is timestamp (It's limited to 20 seconds.)
		md5Key := s.getEscapeString("auth_key")
		timestamp := s.GetIntNoErr("timestamp")
		configKey := beego.AppConfig.String("auth_key")
		if configKey == "" {
			configKey = crypt.GetRandomString(64)
		}
		timeNowUnix := time.Now().Unix()
		if !(md5Key != "" && (math.Abs(float64(timeNowUnix-int64(timestamp))) <= 20) && (crypt.Md5(configKey+strconv.Itoa(timestamp)) == md5Key)) {
			if s.GetSession("auth") != true {
				s.Redirect(LoginPath(), 302)
			}
		} else {
			s.SetSession("isAdmin", true)
			s.Data["isAdmin"] = true
		}
		if s.GetSession("isAdmin") != nil && !s.GetSession("isAdmin").(bool) {
			s.Ctx.Input.SetData("client_id", s.GetSession("clientId").(int))
			s.Ctx.Input.SetParam("client_id", strconv.Itoa(s.GetSession("clientId").(int)))
			s.Data["isAdmin"] = false
			s.Data["username"] = s.GetSession("username")
			s.CheckUserAuth()
		} else {
			s.Data["isAdmin"] = true
		}
	}
	s.Data["allow_user_login"], _ = beego.AppConfig.Bool("allow_user_login")
	s.Data["allow_flow_limit"], _ = beego.AppConfig.Bool("allow_flow_limit")
	s.Data["allow_rate_limit"], _ = beego.AppConfig.Bool("allow_rate_limit")
	s.Data["allow_connection_num_limit"], _ = beego.AppConfig.Bool("allow_connection_num_limit")
	s.Data["allow_multi_ip"], _ = beego.AppConfig.Bool("allow_multi_ip")
	s.Data["system_info_display"], _ = beego.AppConfig.Bool("system_info_display")
	s.Data["allow_tunnel_num_limit"], _ = beego.AppConfig.Bool("allow_tunnel_num_limit")
	s.Data["allow_local_proxy"], _ = beego.AppConfig.Bool("allow_local_proxy")
	s.Data["allow_user_change_username"], _ = beego.AppConfig.Bool("allow_user_change_username")
}

// 加载模板
func (s *BaseController) display(tpl ...string) {
	s.Data["web_base_url"] = beego.AppConfig.String("web_base_url")
	var tplname string
	if s.Data["menu"] == nil {
		s.Data["menu"] = s.actionName
	}
	if len(tpl) > 0 {
		tplname = strings.Join([]string{tpl[0], "html"}, ".")
	} else {
		tplname = s.controllerName + "/" + s.actionName + ".html"
	}
	ip := s.Ctx.Request.Host
	s.Data["ip"] = common.GetIpByAddr(ip)
	s.Data["bridgeType"] = beego.AppConfig.String("bridge_type")
	if common.IsWindows() {
		s.Data["win"] = ".exe"
	}

	s.Data["p"] = strconv.Itoa(server.Bridge.TunnelPort)

	if bridge.ServerTlsEnable {
		tlsPort := strconv.Itoa(beego.AppConfig.DefaultInt("tls_bridge_port", 8025))
		s.Data["tls_p"] = tlsPort
		s.Data["tls_enable"] = true
		s.Data["p1"] = strconv.Itoa(server.Bridge.TunnelPort) + " / " + tlsPort
	} else {
		s.Data["tls_enable"] = false
		s.Data["p1"] = strconv.Itoa(server.Bridge.TunnelPort)
	}

	s.Data["proxyPort"] = beego.AppConfig.String("hostPort")
	s.Layout = "public/layout.html"
	s.TplName = tplname
}

// 错误
func (s *BaseController) error() {
	s.Data["web_base_url"] = beego.AppConfig.String("web_base_url")
	s.Layout = "public/layout.html"
	s.TplName = "public/error.html"
}

// getEscapeString
func (s *BaseController) getEscapeString(key string) string {
	return html.EscapeString(s.GetString(key))
}

// 去掉没有err返回值的int
func (s *BaseController) GetIntNoErr(key string, def ...int) int {
	strv := s.Ctx.Input.Query(key)
	if len(strv) == 0 && len(def) > 0 {
		return def[0]
	}
	val, _ := strconv.Atoi(strv)
	return val
}

// 获取去掉错误的bool值
func (s *BaseController) GetBoolNoErr(key string, def ...bool) bool {
	strv := s.Ctx.Input.Query(key)
	if len(strv) == 0 && len(def) > 0 {
		return def[0]
	}
	val, _ := strconv.ParseBool(strv)
	return val
}

// ajax正确返回
func (s *BaseController) AjaxOk(str string) {
	s.Data["json"] = ajax(str, 1)
	s.ServeJSON()
	s.StopRun()
}

// ajax正确返回
func (s *BaseController) AjaxOkWithId(str string, id int) {
	s.Data["json"] = ajaxWithId(str, 1, id)
	s.ServeJSON()
	s.StopRun()
}

// ajax错误返回
func (s *BaseController) AjaxErr(str string) {
	s.Data["json"] = ajax(str, 0)
	s.ServeJSON()
	s.StopRun()
}

// 组装ajax
func ajax(str string, status int) map[string]interface{} {
	json := make(map[string]interface{})
	json["status"] = status
	json["msg"] = str
	return json
}

// 组装ajax
func ajaxWithId(str string, status int, id int) map[string]interface{} {
	json := make(map[string]interface{})
	json["status"] = status
	json["msg"] = str
	json["id"] = id
	return json
}

// ajax table返回
func (s *BaseController) AjaxTable(list interface{}, cnt int, recordsTotal int, kwargs map[string]interface{}) {
	json := make(map[string]interface{})
	json["rows"] = list
	json["total"] = recordsTotal
	if kwargs != nil {
		for k, v := range kwargs {
			if v != nil {
				json[k] = v
			}
		}
	}
	s.Data["json"] = json
	s.ServeJSON()
	s.StopRun()
}

// ajax table参数
func (s *BaseController) GetAjaxParams() (start, limit int) {
	return s.GetIntNoErr("offset"), s.GetIntNoErr("limit")
}

func (s *BaseController) SetInfo(name string) {
	s.Data["name"] = name
}

func (s *BaseController) SetType(name string) {
	s.Data["type"] = name
}

func (s *BaseController) CheckUserAuth() {
	if s.controllerName == "client" {
		if s.actionName == "add" {
			s.StopRun()
			return
		}
		if id := s.GetIntNoErr("id"); id != 0 {
			if id != s.GetSession("clientId").(int) {
				s.StopRun()
				return
			}
		}
	}
	if s.controllerName == "index" {
		if id := s.GetIntNoErr("id"); id != 0 {
			belong := false
			if strings.Contains(s.actionName, "h") {
				if v, ok := file.GetDb().JsonDb.Hosts.Load(id); ok {
					if v.(*file.Host).Client.Id == s.GetSession("clientId").(int) {
						belong = true
					}
				}
			} else {
				if v, ok := file.GetDb().JsonDb.Tasks.Load(id); ok {
					if v.(*file.Tunnel).Client.Id == s.GetSession("clientId").(int) {
						belong = true
					}
				}
			}
			if !belong {
				s.StopRun()
			}
		}
	}
}
