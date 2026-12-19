package controllers

import (
	"strings"
	"testing"

	"github.com/astaxie/beego"
	"github.com/astaxie/beego/cache"
	"github.com/astaxie/beego/utils/captcha"
)

// resetLoginRecord 清空登录失败记录，避免用例间互相影响
func resetLoginRecord(t *testing.T) {
	t.Helper()
	loginRecord.Range(func(key, value interface{}) bool {
		loginRecord.Delete(key)
		return true
	})
}

func TestCaptchaNeededAfterOneFailure(t *testing.T) {
	resetLoginRecord(t)
	beego.AppConfig.Set("open_captcha", "true")
	beego.AppConfig.Set("captcha_always", "false")
	CaptchaAlways = false

	ip := "10.0.0.1"

	// 初始状态：没有失败记录，不需要验证码
	if captchaNeeded(ip) {
		t.Fatalf("fresh ip should not require captcha")
	}

	// 失败一次后：需要验证码
	IfLoginFail(ip, true)
	if !captchaNeeded(ip) {
		t.Fatalf("ip with one failure should require captcha")
	}

	// 失败次数继续累加，仍然需要
	IfLoginFail(ip, true)
	if !captchaNeeded(ip) {
		t.Fatalf("ip with multiple failures should require captcha")
	}
}

func TestCaptchaDisabledNeverRequired(t *testing.T) {
	resetLoginRecord(t)
	beego.AppConfig.Set("open_captcha", "false")
	CaptchaAlways = false

	ip := "10.0.0.2"
	IfLoginFail(ip, true)
	if captchaNeeded(ip) {
		t.Fatalf("captcha disabled should never be required")
	}
}

func TestCaptchaAlwaysKeepsRequired(t *testing.T) {
	resetLoginRecord(t)
	beego.AppConfig.Set("open_captcha", "true")
	CaptchaAlways = true

	ip := "10.0.0.3"
	if !captchaNeeded(ip) {
		t.Fatalf("captcha_always=true should require captcha for fresh ip")
	}
	CaptchaAlways = false
}

// TestCaptchaVerifyFlow 用真实 captcha 实例验证：错一次后验证码图片可生成、
// 正确码可通过、错误码被拒
func TestCaptchaVerifyFlow(t *testing.T) {
	resetLoginRecord(t)
	beego.AppConfig.Set("open_captcha", "true")
	CaptchaAlways = false

	// 自建 store 并注入，测试中可读取明文码做断言
	store := cache.NewMemoryCache()
	testCpt := captcha.NewCaptcha("/captcha/", store)

	id, err := testCpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha failed: %v", err)
	}

	code := readCaptchaCode(t, store, testCpt, id)
	if len(code) == 0 {
		t.Fatalf("cannot read captcha code")
	}

	// 错误码被拒
	if testCpt.Verify(id, "wrong") && code != "wrong" {
		t.Fatalf("wrong captcha should not verify")
	}

	// 重新生成一个验证正确码（Verify 用后即焚）
	id2, _ := testCpt.CreateCaptcha()
	code2 := readCaptchaCode(t, store, testCpt, id2)
	if !testCpt.Verify(id2, code2) {
		t.Fatalf("correct captcha should verify")
	}

	// 用后即焚：同 id 再次校验应失败
	if testCpt.Verify(id2, code2) {
		t.Fatalf("captcha should be single-use")
	}
}

// readCaptchaCode 从 captcha 缓存中读出明文验证码，仅用于测试断言
func readCaptchaCode(t *testing.T, store cache.Cache, c *captcha.Captcha, id string) string {
	t.Helper()
	v, ok := store.Get(c.CachePrefix + id).([]byte)
	if !ok {
		t.Fatalf("captcha %s not found in store", id)
	}
	code := make([]byte, len(v))
	for i, b := range v {
		code[i] = byte('0' + b)
	}
	return string(code)
}

// TestCaptchaHTMLRender 验证码 HTML 应包含隐藏域与可点击刷新的图片
func TestCaptchaHTMLRender(t *testing.T) {
	initCaptcha()
	html := string(createCaptchaHTML())
	if !strings.Contains(html, "captcha_id") {
		t.Fatalf("captcha html missing id field: %s", html)
	}
	if !strings.Contains(html, "captcha-img") {
		t.Fatalf("captcha html missing img: %s", html)
	}
}

// TestBanByFailTimesIgnoresRateLimit 验证通过验证码后不会被 BanTime 频率保护误伤
func TestBanByFailTimesIgnoresRateLimit(t *testing.T) {
	resetLoginRecord(t)

	ip := "10.0.0.4"
	IfLoginFail(ip, true)

	// 刚失败过，IsLoginBan 因 BanTime(5s) 触发频率保护
	if !IsLoginBan(ip, IpBanTime) {
		t.Fatalf("expected rate-limit block right after failure")
	}
	// 但按失败次数看远未到封禁阈值
	if isBanByFailTimes(ip, IpBanTime) {
		t.Fatalf("single failure should not be a real ban")
	}

	// 累计到阈值后才是真封禁
	for i := 0; i < MaxFailTimes; i++ {
		IfLoginFail(ip, true)
	}
	if !isBanByFailTimes(ip, IpBanTime) {
		t.Fatalf("reaching max fail times should be a real ban")
	}
}
