package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func waitHistory(t *testing.T, m *Manager, n int) []HistoryEntry {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h := m.History()
		if len(h) >= n {
			return h
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待通知历史超时，期望至少 %d 条，实际 %d 条", n, len(m.History()))
	return nil
}

func TestConfigSaveAndReload(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	defer m.Stop()

	cfg := m.GetConfig()
	if !cfg.Events.CertExpire || len(cfg.CertExpireDays) != 5 {
		t.Fatalf("默认配置不符合预期: %+v", cfg)
	}
	cfg.Enabled = true
	cfg.PushPlusToken = "  abc123  "
	cfg.CertExpireDays = []int{7, 3, 3, 999, 0, 14}
	cfg.Webhooks = []Webhook{{Name: "hook", URL: "https://example.com/hook", Enabled: true, Events: []string{"cert_failed", "bogus"}}}
	saved, err := m.SaveConfig(cfg)
	if err != nil {
		t.Fatalf("SaveConfig 失败: %v", err)
	}
	if saved.PushPlusToken != "abc123" {
		t.Fatalf("token 应去除空白: %q", saved.PushPlusToken)
	}
	if len(saved.CertExpireDays) != 3 || saved.CertExpireDays[0] != 14 || saved.CertExpireDays[2] != 3 {
		t.Fatalf("到期天数规范化错误: %v", saved.CertExpireDays)
	}
	if len(saved.Webhooks) != 1 || saved.Webhooks[0].Id <= 0 || len(saved.Webhooks[0].Events) != 1 {
		t.Fatalf("webhook 规范化错误: %+v", saved.Webhooks)
	}
	if _, err := m.SaveConfig(Config{PushPlusToken: "bad token", CertExpireDays: []int{1}}); err == nil {
		t.Fatal("含空白 token 应保存失败")
	}
	if _, err := m.SaveConfig(Config{Webhooks: []Webhook{{URL: "ftp://x"}}, CertExpireDays: []int{1}}); err == nil {
		t.Fatal("非法 webhook 协议应保存失败")
	}

	// 重新加载应保持一致
	m2 := NewManager(dir)
	defer m2.Stop()
	got := m2.GetConfig()
	if !got.Enabled || got.PushPlusToken != "abc123" || len(got.Webhooks) != 1 {
		t.Fatalf("重新加载配置不一致: %+v", got)
	}
}

func TestPushPlusSendAndHistory(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	defer m.Stop()

	var mu sync.Mutex
	var got map[string]interface{}
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var p map[string]interface{}
		_ = json.Unmarshal(b, &p)
		mu.Lock()
		got = p
		gotPath = r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"msg":"请求成功","data":"x"}`))
	}))
	defer srv.Close()
	m.pushPlusURL = srv.URL + "/send"

	cfg := m.GetConfig()
	cfg.Enabled = true
	cfg.PushPlusToken = "tok-abc"
	cfg.PushPlusTemplate = "html"
	cfg.Events = Events{CertExpire: true}
	if _, err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// 未订阅的事件不应发送
	m.Enqueue(EventCertIssued, "不应发送", "x")
	// 订阅的事件应发送
	m.Enqueue(EventCertExpire, "证书即将到期", "line1\nline2")
	h := waitHistory(t, m, 1)
	if len(h) != 1 {
		t.Fatalf("应仅收到 1 条历史，实际 %d", len(h))
	}
	if !h[0].OK || h[0].Title != "[nps]证书即将到期" || h[0].Event != EventCertExpire {
		t.Fatalf("历史条目异常: %+v", h[0])
	}
	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/send" || got["token"] != "tok-abc" || got["template"] != "html" {
		t.Fatalf("PushPlus 请求体异常: %v path=%s", got, gotPath)
	}
	if got["content"] != "line1<br>line2" {
		t.Fatalf("html 模板应换行转 <br>: %v", got["content"])
	}
	if got["title"] != "[nps]证书即将到期" {
		t.Fatalf("标题异常: %v", got["title"])
	}
}

func TestWebhookSignatureAndFailure(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	defer m.Stop()

	var mu sync.Mutex
	var sig string
	var event string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		sig = r.Header.Get("X-NPS-Signature")
		event = r.Header.Get("X-NPS-Event")
		body = b
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	cfg := m.GetConfig()
	cfg.Enabled = true
	cfg.PushPlusToken = ""
	cfg.Events = Events{ClientOnline: true, ClientOffline: true}
	cfg.Webhooks = []Webhook{{Name: "hook", URL: srv.URL, Secret: "s3cr3t", Enabled: true, Events: []string{EventClientOnline, EventClientOffline}}}
	if _, err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	m.ClientOnline(5, "办公室", "1.2.3.4:5678")
	h := waitHistory(t, m, 1)
	if !h[0].OK {
		t.Fatalf("webhook 应发送成功: %+v", h[0])
	}
	mu.Lock()
	mac := hmac.New(sha256.New, []byte("s3cr3t"))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sig != want || event != EventClientOnline {
		t.Fatalf("签名或事件头错误: sig=%s want=%s event=%s", sig, want, event)
	}
	mu.Unlock()

	// 重复上线不应重复通知
	m.ClientOnline(5, "办公室", "1.2.3.4:5678")
	m.ClientOffline(5, "办公室")
	m.ClientOffline(5, "办公室")
	h = waitHistory(t, m, 2)
	time.Sleep(100 * time.Millisecond)
	h = m.History()
	if len(h) != 2 || h[0].Event != EventClientOffline {
		t.Fatalf("上下线通知次数错误: %+v", h)
	}
}

func TestSendOnceDedupe(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	defer m.Stop()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":200,"msg":"ok"}`))
	}))
	defer srv.Close()
	m.pushPlusURL = srv.URL

	cfg := m.GetConfig()
	cfg.Enabled = true
	cfg.PushPlusToken = "tok"
	cfg.Events = Events{CertExpire: true}
	if _, err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if !m.SendOnce("k1", EventCertExpire, "t1", "c1", time.Hour) {
		t.Fatal("首次 SendOnce 应发送")
	}
	if m.SendOnce("k1", EventCertExpire, "t1", "c1", time.Hour) {
		t.Fatal("冷却期内 SendOnce 不应重复发送")
	}
	if !m.SendOnce("k2", EventCertExpire, "t2", "c2", time.Hour) {
		t.Fatal("不同 key 应发送")
	}
	waitHistory(t, m, 2)

	// 重新加载后去重状态应持久化
	m2 := NewManager(dir)
	defer m2.Stop()
	m2.pushPlusURL = srv.URL
	if m2.SendOnce("k1", EventCertExpire, "t1", "c1", time.Hour) {
		t.Fatal("重启后冷却期内的 key 不应重发")
	}
}

func TestTestSendWithoutChannel(t *testing.T) {
	m := NewManager(t.TempDir())
	defer m.Stop()
	if _, err := m.TestSend(); err == nil {
		t.Fatal("无渠道时 TestSend 应返回错误")
	}
	cfg := m.GetConfig()
	cfg.PushPlusToken = "bad-token"
	_, _ = m.SaveConfig(cfg)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":999,"msg":"token错误"}`))
	}))
	defer srv.Close()
	m.pushPlusURL = srv.URL
	if _, err := m.TestSend(); err == nil {
		t.Fatal("PushPlus 返回非 200 时应报错")
	}
}
