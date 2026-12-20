package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ehang.io/nps/lib/common"
	"github.com/astaxie/beego/logs"
)

const (
	// PushPlusURL 是 PushPlus 的消息推送接口地址。
	PushPlusURL = "https://www.pushplus.plus/send"

	DefaultTitlePrefix = "[nps]"
	maxHistory         = 200
	queueSize          = 256
)

// 事件类型
const (
	EventCertIssued    = "cert_issued"
	EventCertFailed    = "cert_failed"
	EventCertExpire    = "cert_expire"
	EventCertDeploy    = "cert_deploy"
	EventClientOnline  = "client_online"
	EventClientOffline = "client_offline"
	EventFlowLimit     = "flow_limit"
	EventTest          = "test"
)

// AllEvents 列出所有可订阅的事件（不含测试事件）。
var AllEvents = []string{
	EventCertIssued,
	EventCertFailed,
	EventCertExpire,
	EventCertDeploy,
	EventClientOnline,
	EventClientOffline,
	EventFlowLimit,
}

// Events 控制各类事件是否推送。
type Events struct {
	CertIssued    bool `json:"cert_issued"`
	CertFailed    bool `json:"cert_failed"`
	CertExpire    bool `json:"cert_expire"`
	CertDeploy    bool `json:"cert_deploy"`
	ClientOnline  bool `json:"client_online"`
	ClientOffline bool `json:"client_offline"`
	FlowLimit     bool `json:"flow_limit"`
}

// Webhook 是通用的 HTTP 回调通知渠道。
type Webhook struct {
	Id      int      `json:"id"`
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Secret  string   `json:"secret,omitempty"`
	Enabled bool     `json:"enabled"`
	Events  []string `json:"events,omitempty"` // 为空表示订阅全部事件
}

// Config 是消息提醒配置。
type Config struct {
	Enabled          bool      `json:"enabled"`
	PushPlusToken    string    `json:"pushplus_token"`
	PushPlusTopic    string    `json:"pushplus_topic"`
	PushPlusTemplate string    `json:"pushplus_template"` // html / txt / markdown
	PushPlusChannel  string    `json:"pushplus_channel"`  // 留空为公众号，可选 webhook / cp / mail / sms
	TitlePrefix      string    `json:"title_prefix"`
	Events           Events    `json:"events"`
	CertExpireDays   []int     `json:"cert_expire_days"`
	Webhooks         []Webhook `json:"webhooks"`
}

// HistoryEntry 表示一条已处理的通知记录。
type HistoryEntry struct {
	Time    int64  `json:"time"`
	Event   string `json:"event"`
	Title   string `json:"title"`
	Content string `json:"content"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// Message 是进入发送队列的通知消息。
type Message struct {
	Event   string
	Title   string
	Content string
}

type metaFile struct {
	Config Config           `json:"config"`
	Sent   map[string]int64 `json:"sent"`
}

// Manager 管理通知配置、发送队列与历史记录。
type Manager struct {
	mu          sync.Mutex
	runPath     string
	metaPath    string
	historyPath string

	cfg     Config
	history []HistoryEntry
	sent    map[string]int64

	clientOnline map[int]bool

	queue    chan Message
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	httpClient  *http.Client
	pushPlusURL string
}

var (
	defaultOnce sync.Once
	defaultMgr  *Manager
)

// DefaultConfig 返回默认配置（默认订阅全部事件）。
func DefaultConfig() Config {
	return Config{
		TitlePrefix:      DefaultTitlePrefix,
		PushPlusTemplate: "html",
		Events: Events{
			CertIssued:    true,
			CertFailed:    true,
			CertExpire:    true,
			CertDeploy:    true,
			ClientOnline:  true,
			ClientOffline: true,
			FlowLimit:     true,
		},
		CertExpireDays: []int{30, 14, 7, 3, 1},
	}
}

// GetManager 返回进程级的通知管理器。
func GetManager() *Manager {
	defaultOnce.Do(func() {
		defaultMgr = NewManager(common.GetRunPath())
	})
	return defaultMgr
}

// NewManager 在 runPath 下创建通知管理器（测试可直接调用）。
func NewManager(runPath string) *Manager {
	if abs, err := filepath.Abs(runPath); err == nil {
		runPath = abs
	}
	m := &Manager{
		runPath:      runPath,
		metaPath:     filepath.Join(runPath, "conf", "notify.json"),
		historyPath:  filepath.Join(runPath, "conf", "notify_history.json"),
		cfg:          DefaultConfig(),
		sent:         make(map[string]int64),
		clientOnline: make(map[int]bool),
		queue:        make(chan Message, queueSize),
		stopCh:       make(chan struct{}),
		httpClient:   &http.Client{Timeout: 12 * time.Second},
		pushPlusURL:  PushPlusURL,
	}
	m.load()
	m.wg.Add(1)
	go m.worker()
	return m
}

// Stop 停止后台发送协程（主要用于测试）。
func (m *Manager) Stop() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.wg.Wait()
}

func (m *Manager) load() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, err := os.ReadFile(m.metaPath); err == nil {
		var mf metaFile
		if err := json.Unmarshal(b, &mf); err == nil {
			m.cfg = mf.Config
			if mf.Sent != nil {
				m.sent = mf.Sent
			}
		} else {
			logs.Error("notify: 解析 %s 失败: %v", m.metaPath, err)
		}
	}
	normalizeConfig(&m.cfg)
	if hb, err := os.ReadFile(m.historyPath); err == nil {
		var list []HistoryEntry
		if err := json.Unmarshal(hb, &list); err == nil {
			if len(list) > maxHistory {
				list = list[len(list)-maxHistory:]
			}
			m.history = list
		}
	}
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (m *Manager) saveMetaLocked() error {
	now := time.Now().Unix()
	for k, ts := range m.sent {
		if now-ts > 180*24*3600 {
			delete(m.sent, k)
		}
	}
	b, err := json.MarshalIndent(metaFile{Config: m.cfg, Sent: m.sent}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(m.metaPath, b)
}

func (m *Manager) saveHistoryLocked() {
	b, err := json.MarshalIndent(m.history, "", "  ")
	if err != nil {
		return
	}
	if err := writeAtomic(m.historyPath, b); err != nil {
		logs.Warn("notify: 保存通知历史失败: %v", err)
	}
}

func normalizeConfig(c *Config) {
	c.PushPlusToken = strings.TrimSpace(c.PushPlusToken)
	c.PushPlusTopic = strings.TrimSpace(c.PushPlusTopic)
	c.PushPlusChannel = strings.TrimSpace(c.PushPlusChannel)
	c.TitlePrefix = strings.TrimSpace(c.TitlePrefix)
	if c.TitlePrefix == "" {
		c.TitlePrefix = DefaultTitlePrefix
	}
	switch strings.ToLower(strings.TrimSpace(c.PushPlusTemplate)) {
	case "txt", "text":
		c.PushPlusTemplate = "txt"
	case "markdown", "md":
		c.PushPlusTemplate = "markdown"
	default:
		c.PushPlusTemplate = "html"
	}
	// 到期提醒阈值：去重、限制 1-365、降序
	seen := make(map[int]bool)
	days := make([]int, 0, len(c.CertExpireDays))
	for _, d := range c.CertExpireDays {
		if d <= 0 || d > 365 || seen[d] {
			continue
		}
		seen[d] = true
		days = append(days, d)
	}
	if len(days) == 0 {
		days = []int{30, 14, 7, 3, 1}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(days)))
	if len(days) > 10 {
		days = days[:10]
	}
	c.CertExpireDays = days
	// Webhook 规范化
	maxID := 0
	cleaned := make([]Webhook, 0, len(c.Webhooks))
	for _, w := range c.Webhooks {
		w.Name = strings.TrimSpace(w.Name)
		w.URL = strings.TrimSpace(w.URL)
		w.Secret = strings.TrimSpace(w.Secret)
		if w.URL == "" {
			continue
		}
		if w.Id <= 0 {
			maxID++
			w.Id = maxID
		} else if w.Id > maxID {
			maxID = w.Id
		}
		// 事件过滤去重
		if len(w.Events) > 0 {
			es := make([]string, 0, len(w.Events))
			used := make(map[string]bool)
			for _, e := range w.Events {
				e = strings.ToLower(strings.TrimSpace(e))
				if e == "" || used[e] || !isKnownEvent(e) {
					continue
				}
				used[e] = true
				es = append(es, e)
			}
			w.Events = es
		}
		cleaned = append(cleaned, w)
	}
	c.Webhooks = cleaned
}

func isKnownEvent(e string) bool {
	if e == EventTest {
		return true
	}
	for _, k := range AllEvents {
		if k == e {
			return true
		}
	}
	return false
}

func (c Config) eventEnabled(event string) bool {
	switch event {
	case EventCertIssued:
		return c.Events.CertIssued
	case EventCertFailed:
		return c.Events.CertFailed
	case EventCertExpire:
		return c.Events.CertExpire
	case EventCertDeploy:
		return c.Events.CertDeploy
	case EventClientOnline:
		return c.Events.ClientOnline
	case EventClientOffline:
		return c.Events.ClientOffline
	case EventFlowLimit:
		return c.Events.FlowLimit
	case EventTest:
		return true
	}
	return false
}

func (c Config) hasChannel() bool {
	if strings.TrimSpace(c.PushPlusToken) != "" {
		return true
	}
	for _, w := range c.Webhooks {
		if w.Enabled && w.URL != "" {
			return true
		}
	}
	return false
}

func cloneConfig(c Config) Config {
	cp := c
	cp.CertExpireDays = append([]int(nil), c.CertExpireDays...)
	cp.Webhooks = make([]Webhook, len(c.Webhooks))
	for i, w := range c.Webhooks {
		cp.Webhooks[i] = w
		cp.Webhooks[i].Events = append([]string(nil), w.Events...)
	}
	return cp
}

// GetConfig 返回当前配置的副本。
func (m *Manager) GetConfig() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneConfig(m.cfg)
}

// SaveConfig 校验并保存配置。
func (m *Manager) SaveConfig(cfg Config) (Config, error) {
	cfg.PushPlusToken = strings.TrimSpace(cfg.PushPlusToken)
	if strings.ContainsAny(cfg.PushPlusToken, " \t\r\n") {
		return cfg, errors.New("PushPlus Token 不能包含空白字符")
	}
	if len(cfg.PushPlusToken) > 256 {
		return cfg, errors.New("PushPlus Token 过长")
	}
	nextID := 1
	for _, w := range cfg.Webhooks {
		if w.Id >= nextID {
			nextID = w.Id + 1
		}
	}
	for i := range cfg.Webhooks {
		u := strings.TrimSpace(cfg.Webhooks[i].URL)
		if u == "" {
			continue
		}
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return cfg, fmt.Errorf("Webhook 地址必须以 http:// 或 https:// 开头: %s", u)
		}
		if cfg.Webhooks[i].Id <= 0 {
			cfg.Webhooks[i].Id = nextID
			nextID++
		}
	}
	normalizeConfig(&cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	if err := m.saveMetaLocked(); err != nil {
		return cfg, err
	}
	return cloneConfig(cfg), nil
}

// Enqueue 将通知放入异步发送队列（受总开关、事件开关与渠道配置约束）。
func (m *Manager) Enqueue(event, title, content string) {
	cfg := m.GetConfig()
	if !cfg.Enabled || !cfg.eventEnabled(event) || !cfg.hasChannel() {
		return
	}
	m.enqueueRaw(Message{Event: event, Title: title, Content: content})
}

func (m *Manager) enqueueRaw(msg Message) {
	select {
	case m.queue <- msg:
	default:
		logs.Warn("notify: 通知队列已满，丢弃消息: %s", msg.Title)
	}
}

// SendOnce 在 cooldown 时间内对同一 key 只发送一次通知。
func (m *Manager) SendOnce(key, event, title, content string, cooldown time.Duration) bool {
	cfg := m.GetConfig()
	if !cfg.Enabled || !cfg.eventEnabled(event) || !cfg.hasChannel() {
		return false
	}
	now := time.Now().Unix()
	m.mu.Lock()
	if last, ok := m.sent[key]; ok && now-last < int64(cooldown.Seconds()) {
		m.mu.Unlock()
		return false
	}
	m.sent[key] = now
	_ = m.saveMetaLocked()
	m.mu.Unlock()
	m.enqueueRaw(Message{Event: event, Title: title, Content: content})
	return true
}

func (m *Manager) worker() {
	defer m.wg.Done()
	for {
		select {
		case <-m.stopCh:
			return
		case msg := <-m.queue:
			m.deliver(msg)
		}
	}
}

// deliver 按当前配置通过所有已启用渠道发送一条消息，并记录历史。
func (m *Manager) deliver(msg Message) (ok bool, errMsg string) {
	cfg := m.GetConfig()
	title := cfg.TitlePrefix + msg.Title
	var errs []string
	if cfg.PushPlusToken != "" {
		if err := m.sendPushPlus(cfg, title, msg.Content); err != nil {
			errs = append(errs, "PushPlus: "+err.Error())
		}
	}
	for _, wh := range cfg.Webhooks {
		if !wh.Enabled || wh.URL == "" {
			continue
		}
		if len(wh.Events) > 0 && !containsString(wh.Events, msg.Event) {
			continue
		}
		if err := m.sendWebhook(wh, msg, title); err != nil {
			errs = append(errs, "Webhook "+wh.Name+": "+err.Error())
		}
	}
	if !cfg.hasChannel() {
		errs = append(errs, "未配置通知渠道（请填写 PushPlus Token 或添加 Webhook）")
	}
	ok = len(errs) == 0
	errMsg = strings.Join(errs, "; ")
	entry := HistoryEntry{
		Time:    time.Now().Unix(),
		Event:   msg.Event,
		Title:   title,
		Content: msg.Content,
		OK:      ok,
		Error:   errMsg,
	}
	m.mu.Lock()
	m.history = append(m.history, entry)
	if len(m.history) > maxHistory {
		m.history = m.history[len(m.history)-maxHistory:]
	}
	m.saveHistoryLocked()
	m.mu.Unlock()
	if !ok {
		logs.Warn("notify: 消息发送失败（%s）: %s", title, errMsg)
	}
	return ok, errMsg
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (m *Manager) sendPushPlus(cfg Config, title, content string) error {
	body := content
	if cfg.PushPlusTemplate == "html" {
		body = strings.ReplaceAll(body, "\r\n", "\n")
		body = strings.ReplaceAll(body, "\n", "<br>")
	}
	payload := map[string]interface{}{
		"token":    cfg.PushPlusToken,
		"title":    title,
		"content":  body,
		"template": cfg.PushPlusTemplate,
	}
	if cfg.PushPlusTopic != "" {
		payload["topic"] = cfg.PushPlusTopic
	}
	if cfg.PushPlusChannel != "" {
		payload["channel"] = cfg.PushPlusChannel
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := m.httpClient.Post(m.pushPlusURL, "application/json", bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("请求 PushPlus 失败: %v", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("PushPlus HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	var out struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return fmt.Errorf("解析 PushPlus 响应失败: %v", err)
	}
	if out.Code != 200 {
		return fmt.Errorf("PushPlus 返回错误(%d): %s", out.Code, out.Msg)
	}
	return nil
}

func (m *Manager) sendWebhook(wh Webhook, msg Message, title string) error {
	payload := map[string]interface{}{
		"event":     msg.Event,
		"title":     title,
		"content":   msg.Content,
		"timestamp": time.Now().Unix(),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, wh.URL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-NPS-Event", msg.Event)
	if wh.Secret != "" {
		mac := hmac.New(sha256.New, []byte(wh.Secret))
		mac.Write(b)
		req.Header.Set("X-NPS-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// TestSend 立即发送一条测试通知并返回结果（不受总开关限制）。
func (m *Manager) TestSend() (string, error) {
	cfg := m.GetConfig()
	if !cfg.hasChannel() {
		return "", errors.New("未配置通知渠道（请填写 PushPlus Token 或添加已启用的 Webhook）")
	}
	content := fmt.Sprintf("这是一条来自 nps 的测试消息。\n时间：%s\n如果你收到本消息，说明消息提醒配置正确。", time.Now().Format("2006-01-02 15:04:05"))
	msg := Message{Event: EventTest, Title: "测试消息", Content: content}
	ok, errMsg := m.deliver(msg)
	if !ok {
		return "", errors.New(errMsg)
	}
	return "测试消息已发送，请检查接收端", nil
}

// History 返回通知历史（最新在前）。
func (m *Manager) History() []HistoryEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]HistoryEntry, 0, len(m.history))
	for i := len(m.history) - 1; i >= 0; i-- {
		out = append(out, m.history[i])
	}
	return out
}

// ClearHistory 清空通知历史。
func (m *Manager) ClearHistory() {
	m.mu.Lock()
	m.history = nil
	m.saveHistoryLocked()
	m.mu.Unlock()
}

// ClientOnline 在客户端首次上线时通知（重复连接只通知一次）。
func (m *Manager) ClientOnline(id int, remark, addr string) {
	if id <= 0 {
		return
	}
	m.mu.Lock()
	if m.clientOnline[id] {
		m.mu.Unlock()
		return
	}
	m.clientOnline[id] = true
	m.mu.Unlock()
	name := fmt.Sprintf("客户端 #%d", id)
	if strings.TrimSpace(remark) != "" {
		name += " " + strings.TrimSpace(remark)
	}
	detail := fmt.Sprintf("客户端 %s 已上线。\n时间：%s", name, time.Now().Format("2006-01-02 15:04:05"))
	if strings.TrimSpace(addr) != "" {
		detail += "\n地址：" + strings.TrimSpace(addr)
	}
	m.Enqueue(EventClientOnline, name+" 已上线", detail)
}

// ClientOffline 在客户端离线时通知（仅当此前已上线）。
func (m *Manager) ClientOffline(id int, remark string) {
	if id <= 0 {
		return
	}
	m.mu.Lock()
	wasOnline := m.clientOnline[id]
	delete(m.clientOnline, id)
	m.mu.Unlock()
	if !wasOnline {
		return
	}
	name := fmt.Sprintf("客户端 #%d", id)
	if strings.TrimSpace(remark) != "" {
		name += " " + strings.TrimSpace(remark)
	}
	detail := fmt.Sprintf("客户端 %s 已离线。\n时间：%s", name, time.Now().Format("2006-01-02 15:04:05"))
	m.Enqueue(EventClientOffline, name+" 已离线", detail)
}

// FlowLimit 在客户端流量超过限额时通知（同一客户端每小时最多一次）。
func (m *Manager) FlowLimit(clientId int, remark string) {
	name := fmt.Sprintf("客户端 #%d", clientId)
	if strings.TrimSpace(remark) != "" {
		name += " " + strings.TrimSpace(remark)
	}
	detail := fmt.Sprintf("客户端 %s 的流量已超过设定的流量限额（FlowLimit）。\n时间：%s", name, time.Now().Format("2006-01-02 15:04:05"))
	m.SendOnce(fmt.Sprintf("flow-limit:%d", clientId), EventFlowLimit, name+" 流量超限", detail, time.Hour)
}
