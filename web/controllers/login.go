package controllers

import (
	"html/template"
	"math/rand"
	"net"
	"regexp"
	"sync"
	"time"


	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/crypt"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/server"
	"github.com/astaxie/beego"
	"github.com/astaxie/beego/logs"
)

type LoginController struct {
	beego.Controller
	// captchaPassed 标记本次请求已通过图形验证码。
	// 通过验证码说明是人工操作，不应再被 BanTime 频率保护连带拦截。
	captchaPassed bool
}

// 封禁相关配置（可通过 nps.conf 配置）
var BanTime int64 = 5        // 同一 key 两次登录最小间隔（秒），防止高频请求
var IpBanTime int64 = 180    // IP 封禁时间（秒）
var UserBanTime int64 = 3600 // 用户名封禁时间（秒）
var MaxFailTimes int = 10    // 最大失败次数

// TotpSecret 管理员两步验证密钥（为空表示关闭 2FA）
var TotpSecret string

// CaptchaAlways 验证码常显：true 表示每次登录都要求验证码；
// false 表示仅在同一 IP 出现登录失败后才要求验证码（默认行为）
var CaptchaAlways bool

// MaxLoginSkew 加密登录负载允许的时间偏差（毫秒）
var MaxLoginSkew int64 = 5 * 60 * 1000

var loginRecord sync.Map
var loginRecordCleanerOnce sync.Once


type record struct {
	mu                sync.Mutex
	hasLoginFailTimes int
	lastLoginTime     time.Time
}

// BanRecord 封禁记录，用于展示给管理员
type BanRecord struct {
	Key           string `json:"key"`
	FailTimes     int    `json:"fail_times"`
	LastLoginTime string `json:"last_login_time"`
	IsBanned      bool   `json:"is_banned"`
	BanType       string `json:"ban_type"`
}

// ---------- 登录入口配置 ----------
// web_login_entry 可自定义登录入口路径 /login/<entry>，默认 meteor
var defaultLoginEntry = "meteor"
var loginEntryRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// LoginEntry 返回登录入口关键字（仅允许字母、数字、下划线、连字符，防止路径穿越）
func LoginEntry() string {
	e := beego.AppConfig.String("web_login_entry")
	if e == "" {
		return defaultLoginEntry
	}
	if !loginEntryRe.MatchString(e) {
		logs.Warn("invalid web_login_entry %q, fallback to %q", e, defaultLoginEntry)
		return defaultLoginEntry
	}
	return e
}

// LoginPath 返回完整登录入口 URL（含 web_base_url 前缀）
func LoginPath() string {
	return beego.AppConfig.String("web_base_url") + "/login/" + LoginEntry()
}

// InitLogin 初始化登录相关配置，从 nps.conf 读取
func InitLogin() {
	BanTime = beego.AppConfig.DefaultInt64("login_ban_time", 5)
	IpBanTime = beego.AppConfig.DefaultInt64("login_ip_ban_time", 180)
	UserBanTime = beego.AppConfig.DefaultInt64("login_user_ban_time", 3600)
	MaxFailTimes = beego.AppConfig.DefaultInt("login_max_fail_times", 10)
	TotpSecret = beego.AppConfig.String("totp_secret")
	// open_captcha 开启验证码；captcha_always=true 时每次登录都要验证码，
	// 默认（false）在同一 IP 登录失败一次后才要求验证码
	CaptchaAlways = beego.AppConfig.DefaultBool("captcha_always", false)
	if TotpSecret != "" && !crypt.IsValidTOTPSecret(TotpSecret) {
		logs.Warn("totp_secret in nps.conf is not a valid base32 secret, 2FA disabled")
		TotpSecret = ""
	}

	// 注册登录入口模板函数，供 register.html 等页面使用
	beego.AddFuncMap("login_url", func() template.HTML {
		return template.HTML(LoginPath())
	})

	startLoginRecordCleaner()

	// 图形验证码：沿用 beego 自带渲染，仅调整「何时要求输入」的时机
	initCaptcha()

	// 注册验证码模板函数。login/index.html 中使用了 {{create_captcha}}，
	// Go 模板在解析期就会校验函数是否存在，缺失会直接 panic。
	beego.AddFuncMap("create_captcha", func() template.HTML {
		return createCaptchaHTML()
	})
}

func startLoginRecordCleaner() {
	loginRecordCleanerOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for range ticker.C {
				CleanBanRecord(true)
			}
		}()
	})
}

func (self *LoginController) Meteor() {
	// 登录页含一次性 nonce，禁止浏览器缓存，防止提交过期 nonce
	self.Ctx.Output.Header("Cache-Control", "no-store, no-cache, must-revalidate")
	self.Ctx.Output.Header("Pragma", "no-cache")
	webBaseUrl := beego.AppConfig.String("web_base_url")
	ip, _, _ := net.SplitHostPort(self.Ctx.Request.RemoteAddr)
	if self.doLogin("", "", "", false) {
		self.Redirect(webBaseUrl+"/index/index", 302)
		return
	}
	// 生成登录 nonce，配合 RSA 加密负载防重放（仅加密负载强制校验）
	nonce := crypt.GetRandomString(16)
	self.SetSession("login_nonce", nonce)
	self.Data["login_nonce"] = nonce
	if pub, err := crypt.GetRSAPublicKeyPEM(); err == nil {
		self.Data["public_key"] = pub
	}
	self.Data["totp_enable"] = TotpSecret != ""
	self.Data["totp_len"] = crypt.TotpLen
	self.Data["web_base_url"] = webBaseUrl
	self.Data["register_allow"], _ = beego.AppConfig.Bool("allow_user_register")
	// 仅在同一 IP 已出现登录失败后才渲染验证码输入框（正常用户免打扰）
	self.Data["captcha_open"] = captchaNeeded(ip)
	self.TplName = "login/index.html"
}

func (self *LoginController) Verify() {
	username := self.GetString("username")
	password := self.GetString("password")
	ip, _, _ := net.SplitHostPort(self.Ctx.Request.RemoteAddr)

	// RSA 加密负载解析：新前端发送 base64(RSA(JSON))，
	// 解析失败则按明文处理，兼容旧脚本/curl 登录方式
	totp := self.GetString("code")
	if pl, err := crypt.ParseLoginPayload(password); err == nil {
		password = pl.Password
		// nonce 防重放校验（仅加密负载强制）
		stored := self.GetSession("login_nonce")
		if stored == nil || stored.(string) != pl.Nonce {
			// 注意：此处不计入封禁计数——页面缓存、多标签页、服务重启
			// 都会导致 nonce 失配，属于正常场景而非攻击
			logs.Warn("Invalid login nonce from %s", ip)
			self.Data["json"] = map[string]interface{}{"status": 0, "msg": "login session expired, please retry"}
			self.ServeJSON()
			return
		}
		// 时间戳校验，防重放
		if !crypt.TimeSkewOk(pl.Timestamp, MaxLoginSkew) {
			logs.Warn("Login payload timestamp expired from %s", ip)
			IfLoginFail(ip, true)
			self.Data["json"] = map[string]interface{}{"status": 0, "msg": "login request expired, please retry"}
			self.ServeJSON()
			return
		}
		// 用后即焚
		self.SetSession("login_nonce", crypt.GetRandomString(16))
	} else if TotpSecret != "" && len(password) > crypt.TotpLen && isDigits(password[len(password)-crypt.TotpLen:]) {
		// 兼容"密码后拼接验证码"的旧方式
		totp = password[len(password)-crypt.TotpLen:]
		password = password[:len(password)-crypt.TotpLen]
	}

	isIpBan := IsLoginBan(ip, IpBanTime)
	isUserBan := IsLoginBan(username, UserBanTime)

	// 验证码是否生效：开启开关且本次需要验证码
	captchaRequired := captchaNeeded(ip)
	captchaPassed := false
	if captchaRequired {
		if !verifyCaptchaReq(self.Ctx.Request) {
			IfLoginFail(ip, true)
			self.Data["json"] = map[string]interface{}{"status": 0, "msg": "the verification code is wrong, please get it again and try again"}
			self.ServeJSON()
			return
		}
		captchaPassed = true
	}
	self.captchaPassed = captchaPassed

	// 检查 IP 封禁。已通过验证码的请求视为人工操作，
	// 只按失败次数判断真封禁，不受 BanTime 频率保护的连带影响
	if captchaPassed {
		isIpBan = isBanByFailTimes(ip, IpBanTime)
		isUserBan = isBanByFailTimes(username, UserBanTime)
	}

	// 检查 IP 封禁
	if isIpBan {
		logs.Warn("IP %s is banned from login", ip)
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "your IP has been temporarily banned due to too many failed attempts"}
		self.ServeJSON()
		return
	}

	// 检查用户封禁
	if isUserBan {
		logs.Warn("User %s is banned from login", username)
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "this account has been temporarily banned due to too many failed attempts"}
		self.ServeJSON()
		return
	}

	// 添加随机微小延迟，防止时序攻击
	time.Sleep(time.Millisecond * time.Duration(rand.Intn(20)))

	if self.doLogin(username, password, totp, true) {
		logs.Info("Login success for user %s from %s", username, ip)
		self.Data["json"] = map[string]interface{}{"status": 1, "msg": "login success"}
	} else {
		logs.Warn("Login failed for user %s from %s", username, ip)
		IfLoginFail(username, true)
		self.Data["json"] = map[string]interface{}{"status": 0, "msg": "username or password incorrect"}
	}
	self.ServeJSON()
}

// isDigits 判断字符串是否全为数字
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// adminAuth 管理员登录校验，支持 TOTP 双因素
func adminAuth(username, password, totp string) bool {
	if username != beego.AppConfig.String("web_username") {
		return false
	}
	if TotpSecret != "" {
		ok := false
		if totp != "" {
			ok, _ = crypt.ValidateTOTPCode(TotpSecret, totp)
		}
		if !ok {
			return false
		}
	}
	return password == beego.AppConfig.String("web_password")
}

func (self *LoginController) doLogin(username, password, totp string, explicit bool) bool {
	CleanBanRecord(false)

	ip, _, _ := net.SplitHostPort(self.Ctx.Request.RemoteAddr)

	// 检查 IP 封禁
	if explicit && IsLoginBan(ip, IpBanTime) {
		if !self.captchaPassed || isBanByFailTimes(ip, IpBanTime) {
			return false
		}
	}

	// 检查用户名封禁
	if explicit && username != "" && IsLoginBan(username, UserBanTime) {
		if !self.captchaPassed || isBanByFailTimes(username, UserBanTime) {
			return false
		}
	}

	var auth bool
	// 管理员登录（支持 TOTP 双因素）
	if adminAuth(username, password, totp) {
		self.SetSession("isAdmin", true)
		self.DelSession("clientId")
		self.DelSession("username")
		auth = true
		server.Bridge.Register.Store(common.GetIpByAddr(self.Ctx.Input.IP()), time.Now().Add(time.Hour*time.Duration(2)))
	}

	// 普通用户登录
	b, err := beego.AppConfig.Bool("allow_user_login")
	if err == nil && b && !auth {
		file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
			v := value.(*file.Client)
			if !v.Status || v.NoDisplay {
				return true
			}
			if v.WebUserName == "" && v.WebPassword == "" {
				if username != "user" || v.VerifyKey != password {
					return true
				} else {
					auth = true
				}
			}
			if !auth && v.WebPassword == password && v.WebUserName == username {
				auth = true
			}
			if auth {
				self.SetSession("isAdmin", false)
				self.SetSession("clientId", v.Id)
				self.SetSession("username", v.WebUserName)
				return false
			}
			return true
		})
	}

	if auth {
		self.SetSession("auth", true)
		loginRecord.Delete(ip)
		if username != "" {
			loginRecord.Delete(username)
		}
		return true
	}

	// 登录失败记录
	IfLoginFail(ip, explicit)
	return false
}

// CaptchaRequired 判断当前来源是否需要输入验证码。
// 规则：open_captcha 开启后，同一 IP 一旦出现登录失败记录，后续登录必须带验证码，
// 避免正常用户每次登录都输入图形验证码，同时阻断暴力破解。
func CaptchaRequired(ip string) bool {
	if ip == "" {
		return false
	}
	v, ok := loginRecord.Load(ip)
	if !ok {
		return false
	}
	r := v.(*record)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hasLoginFailTimes > 0
}

// captchaEnabled 验证码功能总开关（nps.conf open_captcha）
func captchaEnabled() bool {
	b, _ := beego.AppConfig.Bool("open_captcha")
	return b
}

// captchaNeeded 综合判断本次登录是否必须提供验证码
func captchaNeeded(ip string) bool {
	if !captchaEnabled() {
		return false
	}
	if CaptchaAlways {
		return true
	}
	return CaptchaRequired(ip)
}

// isBanByFailTimes 只按失败次数判断是否真正封禁，忽略 BanTime 频率保护。
// 用于「已通过验证码」的请求：验证码本身已证明是人操作，不应再被频率保护拦下。
func isBanByFailTimes(key string, ti int64) bool {
	if key == "" {
		return false
	}
	v, ok := loginRecord.Load(key)
	if !ok {
		return false
	}
	r := v.(*record)
	r.mu.Lock()
	defer r.mu.Unlock()
	duration := time.Now().Unix() - r.lastLoginTime.Unix()
	if duration >= ti {
		return false
	}
	return r.hasLoginFailTimes >= MaxFailTimes
}

// IfLoginFail 记录登录失败
func IfLoginFail(key string, explicit bool) {
	if !explicit || key == "" {
		return
	}
	now := time.Now()
	v, loaded := loginRecord.LoadOrStore(key, &record{hasLoginFailTimes: 1, lastLoginTime: now})
	if loaded {
		r := v.(*record)
		r.mu.Lock()
		r.lastLoginTime = now
		r.hasLoginFailTimes++
		r.mu.Unlock()
	}
}

// IsLoginBan 检查 key 是否被封禁
func IsLoginBan(key string, ti int64) bool {
	if key == "" {
		return false
	}
	if v, ok := loginRecord.Load(key); ok {
		r := v.(*record)
		r.mu.Lock()
		defer r.mu.Unlock()

		duration := time.Now().Unix() - r.lastLoginTime.Unix()

		// 请求太频繁（Burst 保护）
		if duration < BanTime {
			logs.Warn("%s request rate too high, login blocked", key)
			return true
		}

		// 超过封禁时间则重置计数
		if duration >= ti {
			r.hasLoginFailTimes = 0
		}

		// 超过最大失败次数
		if r.hasLoginFailTimes >= MaxFailTimes {
			logs.Warn("%s has reached maximum failed attempts, login blocked", key)
			return true
		}
	}
	return false
}

func (self *LoginController) Register() {
	if self.Ctx.Request.Method == "GET" {
		self.Data["web_base_url"] = beego.AppConfig.String("web_base_url")
		self.TplName = "login/register.html"
	} else {
		if b, err := beego.AppConfig.Bool("allow_user_register"); err != nil || !b {
			self.Data["json"] = map[string]interface{}{"status": 0, "msg": "register is not allow"}
			self.ServeJSON()
			return
		}
		if self.GetString("username") == "" || self.GetString("password") == "" || self.GetString("username") == beego.AppConfig.String("web_username") {
			self.Data["json"] = map[string]interface{}{"status": 0, "msg": "please check your input"}
			self.ServeJSON()
			return
		}
		// 支持加密负载，失败则按明文处理
		password := self.GetString("password")
		if pl, err := crypt.ParseLoginPayload(password); err == nil {
			password = pl.Password
		}
		t := &file.Client{
			Status:      true,
			Cnf:         &file.Config{},
			WebUserName: self.GetString("username"),
			WebPassword: password,
			Flow:        &file.Flow{},
		}
		if err := file.GetDb().NewClient(t); err != nil {
			self.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		} else {
			self.Data["json"] = map[string]interface{}{"status": 1, "msg": "register success"}
		}
		self.ServeJSON()
	}
}

func (self *LoginController) Out() {
	self.SetSession("auth", false)
	self.Redirect(LoginPath(), 302)
}

// GetLoginBanList 获取当前所有封禁记录
func GetLoginBanList() []BanRecord {
	var list []BanRecord
	now := time.Now()

	loginRecord.Range(func(key, value interface{}) bool {
		k := key.(string)
		r := value.(*record)

		banType := "username"
		ti := UserBanTime
		if net.ParseIP(k) != nil {
			banType = "ip"
			ti = IpBanTime
		}

		r.mu.Lock()
		fail := r.hasLoginFailTimes
		last := r.lastLoginTime
		r.mu.Unlock()

		duration := now.Unix() - last.Unix()
		isBanned := (duration < BanTime) || (fail >= MaxFailTimes && duration < ti)

		list = append(list, BanRecord{
			Key:           k,
			FailTimes:     fail,
			LastLoginTime: last.Format("2006-01-02 15:04:05"),
			IsBanned:      isBanned,
			BanType:       banType,
		})
		return true
	})
	return list
}

// RemoveLoginBan 手动解除指定 key 的封禁
func RemoveLoginBan(key string) bool {
	if key == "" {
		return false
	}
	if _, ok := loginRecord.Load(key); ok {
		loginRecord.Delete(key)
		return true
	}
	return false
}

// RemoveAllLoginBan 清除所有封禁记录
func RemoveAllLoginBan() {
	loginRecord.Range(func(key, value interface{}) bool {
		loginRecord.Delete(key)
		return true
	})
}

// CleanBanRecord 清理过期的封禁记录
func CleanBanRecord(force bool) {
	if !force && rand.Intn(100) != 1 {
		return
	}

	now := time.Now()
	loginRecord.Range(func(key, value interface{}) bool {
		k := key.(string)
		r := value.(*record)

		ttl := UserBanTime
		if net.ParseIP(k) != nil {
			ttl = IpBanTime
		}

		r.mu.Lock()
		last := r.lastLoginTime
		r.mu.Unlock()

		if now.Unix()-last.Unix() >= ttl {
			loginRecord.Delete(k)
		}
		return true
	})
}