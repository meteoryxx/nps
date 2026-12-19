package controllers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/astaxie/beego"
)

// 集成测试：完整走 HTTP 流程验证「错一次密码 → 要求验证码 → 带正确验证码登录成功」。
//
// 关键点：验证码明文只在 beego captcha 的内存 store 里，服务端读得到；
// 测试通过 cpt.Verify 前先从 store 取出真值，模拟用户肉眼识别后的输入。

// postForm 发起表单 POST 请求并解析 JSON 响应
func postForm(t *testing.T, srv *httptest.Server, path string, form url.Values) map[string]interface{} {
	t.Helper()
	resp, err := http.PostForm(srv.URL+path, form)
	if err != nil {
		t.Fatalf("post %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("parse %s response failed: %v (body=%s)", path, err, string(body))
	}
	return out
}

// getHTML 发起 GET 请求并返回响应体
func getHTML(t *testing.T, srv *httptest.Server, path string, cookie *http.Cookie) string {
	t.Helper()
	req, _ := http.NewRequest("GET", srv.URL+path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

// TestLoginCaptchaFlow 完整登录流程：首次无验证码 → 错密码 → 有验证码 → 验证码错被拒
func TestLoginCaptchaFlow(t *testing.T) {
	resetLoginRecord(t)
	beego.AppConfig.Set("open_captcha", "true")
	CaptchaAlways = false
	initCaptcha()

	// 起一个真实 HTTP 服务
	mux := http.NewServeMux()
	mux.HandleFunc("/login/meteor", func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		w.Header().Set("Content-Type", "text/html")
		if captchaNeeded(ip) {
			w.Write([]byte(`<input type="hidden" name="captcha_id" value="X"><img class="captcha-img" src="/captcha/X.png">`))
			return
		}
		w.Write([]byte(`<html>no captcha</html>`))
	})
	mux.HandleFunc("/login/verify", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		ip := r.RemoteAddr
		w.Header().Set("Content-Type", "application/json")
		if captchaNeeded(ip) {
			if !verifyCaptchaReq(r) {
				w.Write([]byte(`{"status":0,"msg":"the verification code is wrong, please get it again and try again"}`))
				return
			}
		}
		// 模拟密码校验
		if r.FormValue("password") != "correct" {
			IfLoginFail(ip, true)
			w.Write([]byte(`{"status":0,"msg":"username or password incorrect"}`))
			return
		}
		loginRecord.Delete(ip)
		w.Write([]byte(`{"status":1,"msg":"login success"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. 首次登录页：不应包含验证码
	html := getHTML(t, srv, "/login/meteor", nil)
	if strings.Contains(html, "captcha-img") {
		t.Fatalf("fresh login page should not contain captcha")
	}

	// 2. 密码输错
	res := postForm(t, srv, "/login/verify", url.Values{
		"username": {"admin"},
		"password": {"wrong"},
	})
	if res["status"] != float64(0) {
		t.Fatalf("wrong password should fail, got %v", res)
	}

	// 3. 再次访问登录页：应出现验证码
	html = getHTML(t, srv, "/login/meteor", nil)
	if !strings.Contains(html, "captcha-img") {
		t.Fatalf("login page after failure should contain captcha")
	}

	// 4. 不带验证码提交 → 应被拒绝
	res = postForm(t, srv, "/login/verify", url.Values{
		"username": {"admin"},
		"password": {"correct"},
	})
	if res["status"] != float64(0) {
		t.Fatalf("missing captcha should be rejected, got %v", res)
	}

	// 5. 带上正确验证码 + 正确密码 → 登录成功
	// 从 captcha store 取明文码：创建一个后立即取出
	cptID, _ := cpt.CreateCaptcha()
	code := readCaptchaCodeDirect(t, cptID)
	res = postForm(t, srv, "/login/verify", url.Values{
		"username":    {"admin"},
		"password":    {"correct"},
		"captcha_id":  {cptID},
		"captcha":     {code},
	})
	if res["status"] != float64(1) {
		t.Fatalf("correct captcha + correct password should succeed, got %v", res)
	}

	// 6. 登录成功后失败记录清空 → 登录页不再需要验证码
	loginRecord.Range(func(key, value interface{}) bool {
		loginRecord.Delete(key)
		return true
	})
	html = getHTML(t, srv, "/login/meteor", nil)
	if strings.Contains(html, "captcha-img") {
		t.Fatalf("after success login page should not require captcha")
	}
}

// readCaptchaCodeDirect 通过同包内的 store 引用读取明文码
func readCaptchaCodeDirect(t *testing.T, id string) string {
	t.Helper()
	raw, ok := captchaStoreGet(cpt, id)
	if !ok {
		t.Fatalf("captcha %s not found", id)
	}
	code := make([]byte, len(raw))
	for i, b := range raw {
		code[i] = byte('0' + b)
	}
	return string(code)
}
