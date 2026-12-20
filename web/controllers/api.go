package controllers

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"ehang.io/nps/lib/apitoken"
	"ehang.io/nps/lib/audit"
	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/proxyauth"
	"ehang.io/nps/lib/rate"
	"ehang.io/nps/server"
	"ehang.io/nps/server/tool"
	"github.com/astaxie/beego"
)

// APIController 开放接口：只接受 API Token（请求头 X-API-Token 或参数 api_token），
// 不走登录会话；未携带、无效、已过期或来源 IP 不在白名单内时直接返回 401 JSON，
// 只读 Token 调用写接口返回 403 JSON。
type APIController struct {
	beego.Controller
	tokenView apitoken.View
}

func (s *APIController) Prepare() {
	token := strings.TrimSpace(s.Ctx.Input.Header("X-API-Token"))
	if token == "" {
		token = strings.TrimSpace(s.GetString("api_token"))
	}
	view, err := apitoken.GetManager().VerifyView(token, clientIPOf(s.Ctx))
	if err != nil {
		s.Ctx.Output.SetStatus(401)
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		s.StopRun()
		return
	}
	s.tokenView = view
	if view.IsReadOnly() && !isReadOnlyMethod(s.Ctx.Request.Method) {
		s.Ctx.Output.SetStatus(403)
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": apitoken.ErrTokenReadOnly.Error()}
		s.ServeJSON()
		s.StopRun()
		return
	}
}

func (s *APIController) ok(msg string, data interface{}) {
	m := map[string]interface{}{"status": 1, "msg": msg}
	if data != nil {
		m["data"] = data
	}
	s.Data["json"] = m
	s.ServeJSON()
	s.StopRun()
}

func (s *APIController) fail(msg string) {
	s.Data["json"] = map[string]interface{}{"status": 0, "msg": msg}
	s.ServeJSON()
	s.StopRun()
}

func (s *APIController) audit(action, target, detail string) {
	actor := "api-token"
	if s.tokenView.Name != "" {
		actor = "api-token:" + s.tokenView.Name
	}
	audit.GetLogger().Log(audit.Entry{
		Time:   time.Now().Unix(),
		Actor:  actor,
		Action: action,
		Target: target,
		Detail: detail,
		IP:     clientIPOf(s.Ctx),
	})
}

func (s *APIController) intParam(key string, def int) int {
	v, err := s.GetInt(key, def)
	if err != nil {
		return def
	}
	return v
}

func (s *APIController) boolParam(key string, def bool) bool {
	v, err := s.GetBool(key, def)
	if err != nil {
		return def
	}
	return v
}

// provided 判断参数是否出现在请求里（用于「不传就不改」的更新语义）。
func (s *APIController) provided(key string) bool {
	return formProvided(s.Ctx, key)
}

func (s *APIController) page() (start, limit int) {
	start = s.intParam("offset", 0)
	limit = s.intParam("limit", 100)
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if start < 0 {
		start = 0
	}
	return
}

func apiAclMode(v string) int {
	switch v {
	case "1", "white":
		return file.AclWhite
	case "2", "black":
		return file.AclBlack
	default:
		return file.AclOff
	}
}

func clientOrLocalhost(clientId int) (*file.Client, error) {
	if clientId == common.LOCALHOST_CLIENT_ID {
		return file.NewLocalhostClient(), nil
	}
	return file.GetDb().GetClient(clientId)
}

func isProxyTunnelMode(mode string) bool {
	switch mode {
	case "socks5", "httpProxy", "mixProxy":
		return true
	}
	return false
}

func clientView(c *file.Client) map[string]interface{} {
	m := map[string]interface{}{
		"id":                c.Id,
		"remark":            c.Remark,
		"verify_key":        c.VerifyKey,
		"status":            c.Status,
		"is_connect":        c.IsConnect,
		"addr":              c.Addr,
		"version":           c.Version,
		"rate_limit":        c.RateLimit,
		"max_conn":          c.MaxConn,
		"now_conn":          c.NowConn,
		"max_tunnel":        c.MaxTunnelNum,
		"config_conn_allow": c.ConfigConnAllow,
		"web_username":      c.WebUserName,
		"expire_time":       c.ExpireTime,
		"create_time":       c.CreateTime,
	}
	if c.Flow != nil {
		m["flow_limit"] = c.Flow.FlowLimit
		m["flow_in"] = c.Flow.InletFlow
		m["flow_out"] = c.Flow.ExportFlow
	}
	return m
}

func tunnelView(t *file.Tunnel) map[string]interface{} {
	m := map[string]interface{}{
		"id":                     t.Id,
		"mode":                   t.Mode,
		"port":                   t.Port,
		"server_ip":              t.ServerIp,
		"remark":                 t.Remark,
		"status":                 t.Status,
		"run_status":             tunnelRunning(t.Id),
		"password":               t.Password,
		"local_path":             t.LocalPath,
		"strip_pre":              t.StripPre,
		"bypass_global_password": t.BypassGlobalPassword,
		"dest_acl_mode":          t.DestAclMode,
		"dest_acl":               t.DestAcl,
		"proxy_ip_whitelist":     t.ProxyIPWhitelist,
		"proxy_allow_private":    t.ProxyAllowPrivate,
	}
	if t.Client != nil {
		m["client_id"] = t.Client.Id
		m["client_remark"] = t.Client.Remark
		m["client_is_connect"] = t.Client.IsConnect
	}
	if t.Target != nil {
		m["target"] = t.Target.TargetStr
		m["local_proxy"] = t.Target.LocalProxy
	}
	if t.Flow != nil {
		m["flow_in"] = t.Flow.InletFlow
		m["flow_out"] = t.Flow.ExportFlow
	}
	if isProxyTunnelMode(t.Mode) {
		m["proxy_accounts"] = proxyauth.GetManager().ListByTunnel(t.Id)
	}
	return m
}

func hostView(h *file.Host) map[string]interface{} {
	m := map[string]interface{}{
		"id":                  h.Id,
		"host":                h.Host,
		"location":            h.Location,
		"remark":              h.Remark,
		"scheme":              h.Scheme,
		"header_change":       h.HeaderChange,
		"host_change":         h.HostChange,
		"auto_https":          h.AutoHttps,
		"path_rewrite":        h.PathRewrite,
		"redirect_url":        h.RedirectURL,
		"security_headers":    h.SecurityHeaders,
		"ip_acl_mode":         h.IPACLMode,
		"ip_acl":              h.IPACL,
		"deny_ua":             h.DenyUA,
		"referer_whitelist":   h.RefererWhitelist,
		"referer_check_empty": h.RefererCheckEmpty,
		"rate_limit_qps":      h.RateLimitQPS,
		"enable_http2":        h.EnableHTTP2,
		"cert_id":             h.CertId,
		"is_close":            h.IsClose,
	}
	if h.Client != nil {
		m["client_id"] = h.Client.Id
		m["client_remark"] = h.Client.Remark
	}
	if h.Target != nil {
		m["target"] = h.Target.TargetStr
		m["local_proxy"] = h.Target.LocalProxy
	}
	if h.Flow != nil {
		m["flow_in"] = h.Flow.InletFlow
		m["flow_out"] = h.Flow.ExportFlow
	}
	return m
}

func (s *APIController) applyHostSecurityFields(h *file.Host) {
	if s.provided("security_headers") {
		h.SecurityHeaders = strings.TrimSpace(s.GetString("security_headers"))
	}
	if s.provided("ip_acl_mode") {
		mode := s.intParam("ip_acl_mode", 0)
		if mode < 0 || mode > 2 {
			mode = 0
		}
		h.IPACLMode = mode
	}
	if s.provided("ip_acl") {
		h.IPACL = strings.TrimSpace(s.GetString("ip_acl"))
	}
	if s.provided("deny_ua") {
		h.DenyUA = strings.TrimSpace(s.GetString("deny_ua"))
	}
	if s.provided("referer_whitelist") {
		h.RefererWhitelist = strings.TrimSpace(s.GetString("referer_whitelist"))
	}
	if s.provided("referer_check_empty") {
		h.RefererCheckEmpty = s.boolParam("referer_check_empty", false)
	}
	if s.provided("rate_limit_qps") {
		qps := s.intParam("rate_limit_qps", 0)
		if qps < 0 {
			qps = 0
		}
		if qps > 100000 {
			qps = 100000
		}
		h.RateLimitQPS = qps
	}
	if s.provided("enable_http2") {
		h.EnableHTTP2 = s.boolParam("enable_http2", false)
	}
}

// Spec 接口说明
func (s *APIController) Spec() {
	s.ok("ok", map[string]interface{}{
		"auth":     "请求头 X-API-Token 或查询参数 api_token；Token 在「系统运维 → 开放 API Token」里创建，可设置只读/读写权限、到期时间与来源 IP 白名单",
		"scope":    "只读 Token 只能调用 GET 查询接口，写接口返回 403；无效、已过期或来源 IP 不在白名单内的 Token 返回 401",
		"response": "{\"status\":1|0,\"msg\":\"...\",\"data\":...}",
		"endpoints": []map[string]string{
			{"method": "GET", "path": "/api/spec", "desc": "接口说明"},
			{"method": "GET", "path": "/api/clients", "desc": "客户端列表（offset/limit/search/sort/order/client_id）"},
			{"method": "POST", "path": "/api/client/create", "desc": "创建客户端"},
			{"method": "POST", "path": "/api/client/update", "desc": "修改客户端（id 必填，未传的字段保持不变）"},
			{"method": "POST", "path": "/api/client/status", "desc": "启用/停用客户端（id、status）"},
			{"method": "POST", "path": "/api/client/delete", "desc": "删除客户端及其隧道/域名"},
			{"method": "GET", "path": "/api/tunnels", "desc": "隧道列表（type/client_id/search/offset/limit）"},
			{"method": "POST", "path": "/api/tunnel/create", "desc": "创建隧道（代理隧道可带 proxy_accounts）"},
			{"method": "POST", "path": "/api/tunnel/update", "desc": "修改隧道"},
			{"method": "POST", "path": "/api/tunnel/start", "desc": "启动隧道（id）"},
			{"method": "POST", "path": "/api/tunnel/stop", "desc": "停止隧道（id）"},
			{"method": "POST", "path": "/api/tunnel/delete", "desc": "删除隧道（连带删除代理账号）"},
			{"method": "GET", "path": "/api/hosts", "desc": "域名列表（client_id/search/offset/limit）"},
			{"method": "POST", "path": "/api/host/create", "desc": "创建域名"},
			{"method": "POST", "path": "/api/host/update", "desc": "修改域名"},
			{"method": "POST", "path": "/api/host/delete", "desc": "删除域名（id）"},
			{"method": "GET", "path": "/api/proxy/info", "desc": "代理隧道连接信息（id=隧道ID）"},
			{"method": "GET", "path": "/api/proxy/accounts", "desc": "代理账号与 Top 目标（id=隧道ID）"},
			{"method": "POST", "path": "/api/proxy/account/save", "desc": "新增/修改代理账号（id=隧道ID，account=JSON）"},
			{"method": "POST", "path": "/api/proxy/account/delete", "desc": "删除代理账号（id=隧道ID，account_id）"},
		},
	})
}

// ---- 客户端 ----

func (s *APIController) Clients() {
	start, limit := s.page()
	list, cnt := server.GetClientList(start, limit, strings.TrimSpace(s.GetString("search")),
		s.GetString("sort"), s.GetString("order"), s.intParam("client_id", 0))
	rows := make([]map[string]interface{}, 0, len(list))
	for _, c := range list {
		rows = append(rows, clientView(c))
	}
	s.ok("ok", map[string]interface{}{"total": cnt, "rows": rows})
}

func (s *APIController) ClientCreate() {
	webUserName := strings.TrimSpace(s.GetString("web_username"))
	webPassword := s.GetString("web_password")
	if msg := validateClientWebPair(webUserName, webPassword); msg != "" {
		s.fail(msg)
		return
	}
	c := &file.Client{
		VerifyKey: strings.TrimSpace(s.GetString("vkey")),
		Status:    true,
		Remark:    strings.TrimSpace(s.GetString("remark")),
		Cnf: &file.Config{
			U:        s.GetString("u"),
			P:        s.GetString("p"),
			Compress: common.GetBoolByStr(s.GetString("compress")),
			Crypt:    s.boolParam("crypt", false),
		},
		ConfigConnAllow: s.boolParam("config_conn_allow", false),
		RateLimit:       s.intParam("rate_limit", 0),
		MaxConn:         s.intParam("max_conn", 0),
		WebUserName:     webUserName,
		WebPassword:     webPassword,
		MaxTunnelNum:    s.intParam("max_tunnel", 0),
		Flow:            &file.Flow{FlowLimit: int64(s.intParam("flow_limit", 0))},
		BlackIpList:     ParseAccessList(s.GetString("blackiplist"), AccessTypeIP),
		MacList:         ParseAccessList(s.GetString("maclist"), AccessTypeMac),
		ExpireTime:      normalizeExpireTime(s.GetString("expire_time")),
		CreateTime:      time.Now().Format("2006-01-02 15:04:05"),
	}
	if err := file.GetDb().NewClient(c); err != nil {
		s.fail(err.Error())
		return
	}
	s.audit("api.client.create", fmt.Sprintf("#%d", c.Id), "创建客户端 "+c.Remark)
	s.ok("created", map[string]interface{}{"id": c.Id, "verify_key": c.VerifyKey})
}

func (s *APIController) ClientUpdate() {
	id := s.intParam("id", 0)
	c, err := file.GetDb().GetClient(id)
	if err != nil {
		s.fail("client not found")
		return
	}
	if c.Cnf == nil {
		c.Cnf = &file.Config{}
	}
	if c.Flow == nil {
		c.Flow = &file.Flow{}
	}
	if s.provided("vkey") {
		vkey := strings.TrimSpace(s.GetString("vkey"))
		if vkey != "" && vkey != c.VerifyKey {
			if !file.GetDb().VerifyVkey(vkey, c.Id) {
				s.fail("Vkey duplicate, please reset")
				return
			}
			c.VerifyKey = vkey
		}
	}
	if s.provided("web_username") || s.provided("web_password") {
		webUserName := strings.TrimSpace(s.GetString("web_username"))
		webPassword := s.GetString("web_password")
		if msg := validateClientWebPair(webUserName, webPassword); msg != "" {
			s.fail(msg)
			return
		}
		if webUserName != "" && (webUserName == beego.AppConfig.String("web_username") || !file.GetDb().VerifyUserName(webUserName, c.Id)) {
			s.fail("web login username duplicate, please reset")
			return
		}
		c.WebUserName = webUserName
		c.WebPassword = webPassword
	}
	if s.provided("remark") {
		c.Remark = strings.TrimSpace(s.GetString("remark"))
	}
	if s.provided("u") {
		c.Cnf.U = s.GetString("u")
	}
	if s.provided("p") {
		c.Cnf.P = s.GetString("p")
	}
	if s.provided("compress") {
		c.Cnf.Compress = common.GetBoolByStr(s.GetString("compress"))
	}
	if s.provided("crypt") {
		c.Cnf.Crypt = s.boolParam("crypt", c.Cnf.Crypt)
	}
	if s.provided("config_conn_allow") {
		c.ConfigConnAllow = s.boolParam("config_conn_allow", c.ConfigConnAllow)
	}
	if s.provided("rate_limit") {
		c.RateLimit = s.intParam("rate_limit", c.RateLimit)
		if c.Rate != nil {
			c.Rate.Stop()
		}
		if c.RateLimit > 0 {
			c.Rate = rate.NewRate(int64(c.RateLimit * 1024))
		} else {
			c.Rate = rate.NewRate(int64(2 << 23))
		}
		c.Rate.Start()
	}
	if s.provided("max_conn") {
		c.MaxConn = s.intParam("max_conn", c.MaxConn)
	}
	if s.provided("max_tunnel") {
		c.MaxTunnelNum = s.intParam("max_tunnel", c.MaxTunnelNum)
	}
	if s.provided("flow_limit") {
		c.Flow.FlowLimit = int64(s.intParam("flow_limit", int(c.Flow.FlowLimit)))
	}
	if s.provided("blackiplist") {
		c.BlackIpList = ParseAccessList(s.GetString("blackiplist"), AccessTypeIP)
	}
	if s.provided("maclist") {
		c.MacList = ParseAccessList(s.GetString("maclist"), AccessTypeMac)
	}
	if s.provided("expire_time") {
		c.ExpireTime = normalizeExpireTime(s.GetString("expire_time"))
	}
	file.GetDb().JsonDb.StoreClientsToJsonFile()
	s.audit("api.client.update", fmt.Sprintf("#%d", c.Id), "修改客户端 "+c.Remark)
	s.ok("updated", clientView(c))
}

func (s *APIController) ClientStatus() {
	id := s.intParam("id", 0)
	c, err := file.GetDb().GetClient(id)
	if err != nil {
		s.fail("client not found")
		return
	}
	if !s.provided("status") {
		s.fail("status is required")
		return
	}
	c.Status = s.boolParam("status", c.Status)
	if !c.Status {
		server.DelClientConnect(c.Id)
	}
	file.GetDb().JsonDb.StoreClientsToJsonFile()
	s.audit("api.client.status", fmt.Sprintf("#%d", c.Id), fmt.Sprintf("客户端状态改为 %v", c.Status))
	s.ok("updated", map[string]interface{}{"id": c.Id, "status": c.Status})
}

func (s *APIController) ClientDelete() {
	id := s.intParam("id", 0)
	if _, err := file.GetDb().GetClient(id); err != nil {
		s.fail("client not found")
		return
	}
	// 连带清理该客户端隧道下的代理账号
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		t := value.(*file.Tunnel)
		if t.Client != nil && t.Client.Id == id {
			_ = proxyauth.GetManager().DeleteByTunnel(t.Id)
		}
		return true
	})
	if err := file.GetDb().DelClient(id); err != nil {
		s.fail(err.Error())
		return
	}
	server.DelTunnelAndHostByClientId(id, false)
	server.DelClientConnect(id)
	s.audit("api.client.delete", fmt.Sprintf("#%d", id), "删除客户端")
	s.ok("deleted", nil)
}

// ---- 隧道 ----

func (s *APIController) Tunnels() {
	start, limit := s.page()
	list, cnt := server.GetTunnel(start, limit, strings.TrimSpace(s.GetString("type")), s.intParam("client_id", 0),
		strings.TrimSpace(s.GetString("search")), s.GetString("sort"), s.GetString("order"))
	rows := make([]map[string]interface{}, 0, len(list))
	for _, t := range list {
		rows = append(rows, tunnelView(t))
	}
	s.ok("ok", map[string]interface{}{"total": cnt, "rows": rows})
}

func (s *APIController) syncAccountsIfProvided(tunnelId int) error {
	if s.GetString("proxy_accounts_sync") != "1" && !s.provided("proxy_accounts") {
		return nil
	}
	_, err := syncProxyAccounts(tunnelId, s.GetString("proxy_accounts"))
	return err
}

func (s *APIController) TunnelCreate() {
	clientId := s.intParam("client_id", 0)
	mode := strings.TrimSpace(s.GetString("type"))
	target := s.GetString("target")
	password := s.GetString("password")
	localPath := s.GetString("local_path")
	if msg := validateTunnelInput(mode, target, password, localPath); msg != "" {
		s.fail(msg)
		return
	}
	if clientId == 0 {
		s.fail("client is required")
		return
	}
	localProxy := s.boolParam("local_proxy", false)
	if clientId == common.LOCALHOST_CLIENT_ID {
		localProxy = true
	}
	t := &file.Tunnel{
		Port:                 s.intParam("port", 0),
		ServerIp:             s.GetString("server_ip"),
		Mode:                 mode,
		Target:               &file.Target{TargetStr: target, LocalProxy: localProxy},
		Status:               true,
		Remark:               strings.TrimSpace(s.GetString("remark")),
		Password:             password,
		LocalPath:            localPath,
		StripPre:             s.GetString("strip_pre"),
		Flow:                 &file.Flow{},
		BypassGlobalPassword: s.boolParam("bypass_global_password", false),
		DestAclMode:          apiAclMode(s.GetString("dest_acl_mode")),
		DestAcl:              s.GetString("dest_acl"),
		ProxyIPWhitelist:     strings.TrimSpace(s.GetString("proxy_ip_whitelist")),
		ProxyAllowPrivate:    s.boolParam("proxy_allow_private", false),
	}
	if t.Port <= 0 {
		t.Port = tool.GenerateServerPort(t.Mode)
	}
	if !tool.TestServerPort(t.Port, t.Mode) {
		s.fail("The port cannot be opened because it may has been occupied or is no longer allowed.")
		return
	}
	var err error
	if t.Client, err = clientOrLocalhost(clientId); err != nil {
		s.fail(err.Error())
		return
	}
	if t.Client.MaxTunnelNum != 0 && t.Client.GetTunnelNum() >= t.Client.MaxTunnelNum {
		s.fail("The number of tunnels exceeds the limit")
		return
	}
	if err := file.GetDb().NewTask(t); err != nil {
		s.fail(err.Error())
		return
	}
	// 代理账号必须在启动前落库：服务端出网代理启动时会校验至少一个账号
	if err := s.syncAccountsIfProvided(t.Id); err != nil {
		rollbackNewTunnel(t.Id)
		s.fail(err.Error())
		return
	}
	if err := server.AddTask(t); err != nil {
		rollbackNewTunnel(t.Id)
		s.fail(err.Error())
		return
	}
	s.audit("api.tunnel.create", fmt.Sprintf("#%d", t.Id), "创建隧道 "+t.Mode+" 端口 "+strconv.Itoa(t.Port))
	s.ok("created", map[string]interface{}{"id": t.Id, "port": t.Port})
}

func (s *APIController) TunnelUpdate() {
	id := s.intParam("id", 0)
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		s.fail("tunnel not found")
		return
	}
	mode := strings.TrimSpace(s.GetString("type"))
	if mode == "" {
		mode = t.Mode
	}
	target := s.GetString("target")
	if target == "" && t.Target != nil {
		target = t.Target.TargetStr
	}
	password := s.GetString("password")
	if password == "" {
		password = t.Password
	}
	localPath := s.GetString("local_path")
	if localPath == "" {
		localPath = t.LocalPath
	}
	if msg := validateTunnelInput(mode, target, password, localPath); msg != "" {
		s.fail(msg)
		return
	}
	clientId := s.intParam("client_id", 0)
	if clientId == 0 && t.Client != nil {
		clientId = t.Client.Id
	}
	if clientId == 0 {
		s.fail("client is required")
		return
	}
	client, err := clientOrLocalhost(clientId)
	if err != nil {
		s.fail("modified error,the client is not exist")
		return
	}
	t.Client = client
	t.Mode = mode
	if port := s.intParam("port", t.Port); port != t.Port {
		if port <= 0 {
			port = tool.GenerateServerPort(t.Mode)
		}
		if !tool.TestServerPort(port, t.Mode) {
			s.fail("The port cannot be opened because it may has been occupied or is no longer allowed.")
			return
		}
		t.Port = port
	}
	if s.provided("server_ip") {
		t.ServerIp = s.GetString("server_ip")
	}
	localProxy := s.boolParam("local_proxy", t.Target != nil && t.Target.LocalProxy)
	if clientId == common.LOCALHOST_CLIENT_ID {
		localProxy = true
	}
	t.Target = &file.Target{TargetStr: target, LocalProxy: localProxy}
	t.Password = password
	t.LocalPath = localPath
	t.StripPre = s.GetString("strip_pre")
	if s.provided("remark") {
		t.Remark = strings.TrimSpace(s.GetString("remark"))
	}
	if s.provided("bypass_global_password") {
		t.BypassGlobalPassword = s.boolParam("bypass_global_password", t.BypassGlobalPassword)
	}
	if s.provided("dest_acl_mode") {
		t.DestAclMode = apiAclMode(s.GetString("dest_acl_mode"))
	}
	if s.provided("dest_acl") {
		t.DestAcl = s.GetString("dest_acl")
	}
	if s.provided("proxy_ip_whitelist") {
		t.ProxyIPWhitelist = strings.TrimSpace(s.GetString("proxy_ip_whitelist"))
	}
	if s.provided("proxy_allow_private") {
		t.ProxyAllowPrivate = s.boolParam("proxy_allow_private", t.ProxyAllowPrivate)
	}
	file.GetDb().UpdateTask(t)
	if err := s.syncAccountsIfProvided(t.Id); err != nil {
		s.fail(err.Error())
		return
	}
	server.StopServer(t.Id)
	if err := server.StartTask(t.Id); err != nil {
		s.fail(err.Error())
		return
	}
	s.audit("api.tunnel.update", fmt.Sprintf("#%d", t.Id), "修改隧道 "+t.Mode)
	s.ok("updated", tunnelView(t))
}

func (s *APIController) TunnelStart() {
	id := s.intParam("id", 0)
	if err := server.StartTask(id); err != nil {
		s.fail(err.Error())
		return
	}
	s.audit("api.tunnel.start", fmt.Sprintf("#%d", id), "启动隧道")
	s.ok("started", nil)
}

func (s *APIController) TunnelStop() {
	id := s.intParam("id", 0)
	if err := server.StopServer(id); err != nil {
		s.fail(err.Error())
		return
	}
	s.audit("api.tunnel.stop", fmt.Sprintf("#%d", id), "停止隧道")
	s.ok("stopped", nil)
}

func (s *APIController) TunnelDelete() {
	id := s.intParam("id", 0)
	if err := server.DelTask(id); err != nil {
		s.fail(err.Error())
		return
	}
	if err := proxyauth.GetManager().DeleteByTunnel(id); err != nil {
		s.fail(err.Error())
		return
	}
	s.audit("api.tunnel.delete", fmt.Sprintf("#%d", id), "删除隧道")
	s.ok("deleted", nil)
}

// ---- 域名 ----

func (s *APIController) Hosts() {
	start, limit := s.page()
	list, cnt := server.GetHostList(start, limit, s.intParam("client_id", 0),
		strings.TrimSpace(s.GetString("search")), s.GetString("sort"), s.GetString("order"))
	rows := make([]map[string]interface{}, 0, len(list))
	for _, h := range list {
		rows = append(rows, hostView(h))
	}
	s.ok("ok", map[string]interface{}{"total": cnt, "rows": rows})
}

func (s *APIController) HostCreate() {
	clientId := s.intParam("client_id", 0)
	host := strings.TrimSpace(s.GetString("host"))
	target := s.GetString("target")
	if msg := validateHostInput(host, target); msg != "" {
		s.fail(msg)
		return
	}
	if clientId == 0 {
		s.fail("client is required")
		return
	}
	localProxy := s.boolParam("local_proxy", false)
	if clientId == common.LOCALHOST_CLIENT_ID {
		localProxy = true
	}
	h := &file.Host{
		Host:                 host,
		Target:               &file.Target{TargetStr: target, LocalProxy: localProxy},
		HeaderChange:         s.GetString("header"),
		HostChange:           s.GetString("hostchange"),
		Remark:               strings.TrimSpace(s.GetString("remark")),
		Location:             s.GetString("location"),
		Flow:                 &file.Flow{},
		Scheme:               s.GetString("scheme"),
		CertId:               s.intParam("cert_id", 0),
		KeyFilePath:          s.GetString("key_file_path"),
		CertFilePath:         s.GetString("cert_file_path"),
		AutoHttps:            s.boolParam("AutoHttps", false),
		BypassGlobalPassword: s.boolParam("bypass_global_password", false),
		PathRewrite:          s.GetString("path_rewrite"),
		RedirectURL:          s.GetString("redirect_url"),
	}
	s.applyHostSecurityFields(h)
	var err error
	if h.Client, err = clientOrLocalhost(clientId); err != nil {
		s.fail("add error the client can not be found")
		return
	}
	if h.Client.MaxTunnelNum != 0 && h.Client.GetTunnelNum() >= h.Client.MaxTunnelNum {
		s.fail("The number of tunnels exceeds the limit")
		return
	}
	if err := file.GetDb().NewHost(h); err != nil {
		s.fail("add fail" + err.Error())
		return
	}
	s.audit("api.host.create", fmt.Sprintf("#%d", h.Id), "创建域名 "+h.Host)
	s.ok("created", map[string]interface{}{"id": h.Id})
}

func (s *APIController) HostUpdate() {
	id := s.intParam("id", 0)
	h, err := file.GetDb().GetHostById(id)
	if err != nil {
		s.fail("host not found")
		return
	}
	host := strings.TrimSpace(s.GetString("host"))
	if host == "" {
		host = h.Host
	}
	target := s.GetString("target")
	if target == "" && h.Target != nil {
		target = h.Target.TargetStr
	}
	if msg := validateHostInput(host, target); msg != "" {
		s.fail(msg)
		return
	}
	clientId := s.intParam("client_id", 0)
	if clientId == 0 && h.Client != nil {
		clientId = h.Client.Id
	}
	if clientId == 0 {
		s.fail("client is required")
		return
	}
	if h.Host != host {
		tmp := new(file.Host)
		tmp.Host = host
		tmp.Location = s.GetString("location")
		tmp.Scheme = s.GetString("scheme")
		if file.GetDb().IsHostExist(tmp) {
			s.fail("host has exist")
			return
		}
	}
	client, err := clientOrLocalhost(clientId)
	if err != nil {
		s.fail("modified error,the client is not exist")
		return
	}
	h.Client = client
	h.Host = host
	localProxy := s.boolParam("local_proxy", h.Target != nil && h.Target.LocalProxy)
	if clientId == common.LOCALHOST_CLIENT_ID {
		localProxy = true
	}
	h.Target = &file.Target{TargetStr: target, LocalProxy: localProxy}
	if s.provided("header") {
		h.HeaderChange = s.GetString("header")
	}
	if s.provided("hostchange") {
		h.HostChange = s.GetString("hostchange")
	}
	if s.provided("remark") {
		h.Remark = strings.TrimSpace(s.GetString("remark"))
	}
	if s.provided("location") {
		h.Location = s.GetString("location")
	}
	if s.provided("scheme") {
		h.Scheme = s.GetString("scheme")
	}
	if s.provided("cert_id") {
		h.CertId = s.intParam("cert_id", h.CertId)
	}
	if s.provided("key_file_path") {
		h.KeyFilePath = s.GetString("key_file_path")
	}
	if s.provided("cert_file_path") {
		h.CertFilePath = s.GetString("cert_file_path")
	}
	if s.provided("path_rewrite") {
		h.PathRewrite = s.GetString("path_rewrite")
	}
	if s.provided("redirect_url") {
		h.RedirectURL = s.GetString("redirect_url")
	}
	if s.provided("AutoHttps") {
		h.AutoHttps = s.boolParam("AutoHttps", h.AutoHttps)
	}
	if s.provided("bypass_global_password") {
		h.BypassGlobalPassword = s.boolParam("bypass_global_password", h.BypassGlobalPassword)
	}
	s.applyHostSecurityFields(h)
	file.GetDb().JsonDb.StoreHostToJsonFile()
	s.audit("api.host.update", fmt.Sprintf("#%d", h.Id), "修改域名 "+h.Host)
	s.ok("updated", hostView(h))
}

func (s *APIController) HostDelete() {
	id := s.intParam("id", 0)
	if err := file.GetDb().DelHost(id); err != nil {
		s.fail(err.Error())
		return
	}
	s.audit("api.host.delete", fmt.Sprintf("#%d", id), "删除域名")
	s.ok("deleted", nil)
}

// ---- 代理 ----

func (s *APIController) ProxyInfo() {
	id := s.intParam("id", 0)
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		s.fail("tunnel not found")
		return
	}
	s.ok("ok", buildProxyInfo(t, proxyAddressFor(s.Ctx.Request.Host, t)))
}

func (s *APIController) ProxyAccounts() {
	tunnelId := s.intParam("id", 0)
	mgr := proxyauth.GetManager()
	s.ok("ok", map[string]interface{}{
		"accounts": mgr.ListByTunnel(tunnelId),
		"targets":  mgr.Targets(tunnelId, 20),
	})
}

func (s *APIController) ProxyAccountSave() {
	tunnelId := s.intParam("id", 0)
	forms, err := proxyAccountsFromForm(s.GetString("account"))
	if err != nil {
		s.fail(err.Error())
		return
	}
	if len(forms) == 0 {
		s.fail("account is required")
		return
	}
	mgr := proxyauth.GetManager()
	saved := make([]proxyauth.View, 0, len(forms))
	for _, f := range forms {
		in := formToInput(f, tunnelId)
		if in.Id > 0 && !accountBelongsToTunnel(mgr, in.Id, tunnelId) {
			s.fail("账号不属于该隧道")
			return
		}
		v, err := mgr.Save(in)
		if err != nil {
			s.fail(err.Error())
			return
		}
		saved = append(saved, v)
	}
	s.audit("api.proxy.account.save", "tunnel:"+strconv.Itoa(tunnelId), fmt.Sprintf("保存代理账号 %d 个", len(saved)))
	s.ok("saved", saved)
}

func (s *APIController) ProxyAccountDelete() {
	tunnelId := s.intParam("id", 0)
	accountId := s.intParam("account_id", 0)
	mgr := proxyauth.GetManager()
	if !accountBelongsToTunnel(mgr, accountId, tunnelId) {
		s.fail("账号不属于该隧道")
		return
	}
	if err := mgr.Delete(accountId); err != nil {
		s.fail(err.Error())
		return
	}
	s.audit("api.proxy.account.delete", "tunnel:"+strconv.Itoa(tunnelId), "删除代理账号 ID "+strconv.Itoa(accountId))
	s.ok("deleted", nil)
}
