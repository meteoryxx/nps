package controllers

import (
	"html/template"
	"net/http"

	"github.com/astaxie/beego"
	"github.com/astaxie/beego/cache"
	"github.com/astaxie/beego/utils/captcha"
)

// 图形验证码封装。
//
// 渲染与校验沿用 beego 自带的 captcha（斜体点阵数字 + 波浪干扰线 + 噪点），
// 这类样式的干扰线与数字交织，机器 OCR 识别难度高于规整点阵字。
//
// 这里只做两件事：
//  1. 图片路由前缀带上 web_base_url，避免配置子路径时验证码图片 404
//  2. 把校验入口收敛成统一函数，供登录流程调用
//
// 验证码「何时出现」由 login.go 的 captchaNeeded() 决定：
// 默认同一 IP 登录失败一次后才要求输入，captcha_always=true 时每次都要求。

// cpt beego 验证码实例
var cpt *captcha.Captcha

// cptStore 验证码存储，保留引用以便测试读取明文码（生产逻辑不使用）
var cptStore cache.Cache

// initCaptcha 初始化验证码并注册图片路由
func initCaptcha() {
	store := cache.NewMemoryCache()
	cptStore = store
	// 前缀必须包含 web_base_url，否则子路径部署时图片请求 404
	prefix := beego.AppConfig.String("web_base_url") + "/captcha/"
	cpt = captcha.NewCaptcha(prefix, store)
	// 注册图片服务 filter。
	// 这里不用 captcha.NewWithFilter：它会连带 AddFuncMap("create_captcha")，
	// 与 login.go 中显式注册的模板函数重复。
	beego.InsertFilter(prefix+"*", beego.BeforeRouter, cpt.Handler)
}

// createCaptchaHTML 生成验证码 HTML（隐藏域 captcha_id + 可点击刷新的图片）
func createCaptchaHTML() template.HTML {
	if cpt == nil {
		return template.HTML("")
	}
	return cpt.CreateCaptchaHTML()
}

// verifyCaptchaReq 校验请求中的验证码
func verifyCaptchaReq(req *http.Request) bool {
	if cpt == nil {
		return false
	}
	return cpt.VerifyReq(req)
}

// verifyCaptcha 校验验证码 id 与输入值
func verifyCaptcha(id, code string) bool {
	if cpt == nil {
		return false
	}
	return cpt.Verify(id, code)
}

// captchaStoreGet 读取验证码明文（仅供测试断言使用）
func captchaStoreGet(c *captcha.Captcha, id string) ([]byte, bool) {
	if c == nil || cptStore == nil {
		return nil, false
	}
	v, ok := cptStore.Get(c.CachePrefix + id).([]byte)
	return v, ok
}
