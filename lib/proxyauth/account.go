package proxyauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 代理账号相关错误（供调用方 errors.Is 判定）。
var (
	ErrNoAccount     = errors.New("代理账号不存在")
	ErrBadCredential = errors.New("代理账号或密码错误")
	ErrDisabled      = errors.New("代理账号已停用")
	ErrExpired       = errors.New("代理账号已到期")
	ErrFlowLimit     = errors.New("代理账号流量超出配额")
	ErrConnLimit     = errors.New("代理账号并发连接数超出上限")
	ErrRateLimit     = errors.New("代理账号请求频率超出上限")
	ErrDestDenied    = errors.New("目标地址被拒绝")
)

// 账号期限：long 长期（永不过期），short 短期（必须设置到期时间）。
const (
	TermLong  = "long"
	TermShort = "short"
)

// inferTerm 按到期时间推断期限：没有到期时间视为长期，否则视为短期。
func inferTerm(expireAt int64) string {
	if expireAt > 0 {
		return TermShort
	}
	return TermLong
}

// NormalizeTerm 归一化并校验账号期限。
// term 为空时按到期时间推断且不做强校验（兼容隧道页表单与既有 API 调用）；
// 显式传 long 时不允许带到期时间，显式传 short 时到期时间必须晚于当前时间。
func NormalizeTerm(term string, expireAt int64) (string, error) {
	switch strings.ToLower(strings.TrimSpace(term)) {
	case "":
		return inferTerm(expireAt), nil
	case TermLong:
		if expireAt != 0 {
			return "", errors.New("长期账号不能设置到期时间")
		}
		return TermLong, nil
	case TermShort:
		if expireAt <= time.Now().Unix() {
			return "", errors.New("短期账号必须设置晚于当前时间的到期时间")
		}
		return TermShort, nil
	}
	return "", fmt.Errorf("账号期限无效：%s（只支持 long 或 short）", term)
}

// Account 是落盘的代理账号记录（只保存 salt + 哈希，不保存明文密码）。
type Account struct {
	Id           int    `json:"id"`
	TunnelId     int    `json:"tunnel_id"`
	Username     string `json:"username"`
	Salt         string `json:"salt"`
	PasswordHash string `json:"password_hash"`
	Enabled      bool   `json:"enabled"`
	ExpireAt     int64  `json:"expire_at"`  // 到期时间（Unix 秒），0 表示永不过期
	FlowLimit    int64  `json:"flow_limit"` // 流量配额（字节），0 表示不限
	FlowIn       int64  `json:"flow_in"`    // 累计入站字节
	FlowOut      int64  `json:"flow_out"`   // 累计出站字节
	MaxConn      int    `json:"max_conn"`   // 并发连接上限，0 表示不限
	QPS          int    `json:"qps"`        // 每秒新建连接上限，0 表示不限
	Remark       string `json:"remark"`
	Term         string `json:"term,omitempty"` // long / short
	CreatedAt    int64  `json:"created_at"`
}

// Input 是新增/修改账号的入参。Password 为明文，保存时转 salt + 哈希；
// 更新时留空表示沿用原密码。
type Input struct {
	Id        int    `json:"id"`
	TunnelId  int    `json:"tunnel_id"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Enabled   bool   `json:"enabled"`
	ExpireAt  int64  `json:"expire_at"`
	FlowLimit int64  `json:"flow_limit"`
	MaxConn   int    `json:"max_conn"`
	QPS       int    `json:"qps"`
	Remark    string `json:"remark"`
	Term      string `json:"term"` // long / short，留空按到期时间推断
}

// View 是对外展示的账号信息（不含 salt 与哈希，含运行态统计）。
type View struct {
	Id        int    `json:"id"`
	TunnelId  int    `json:"tunnel_id"`
	Username  string `json:"username"`
	Enabled   bool   `json:"enabled"`
	ExpireAt  int64  `json:"expire_at"`
	FlowLimit int64  `json:"flow_limit"`
	FlowIn    int64  `json:"flow_in"`
	FlowOut   int64  `json:"flow_out"`
	MaxConn   int    `json:"max_conn"`
	QPS       int    `json:"qps"`
	Remark    string `json:"remark"`
	Term      string `json:"term"`
	CreatedAt int64  `json:"created_at"`
	NowConn   int    `json:"now_conn"`
	TotalConn int64  `json:"total_conn"`
	Rejected  int64  `json:"rejected"`
	Expired   bool   `json:"expired"`
}

type store struct {
	NextID   int        `json:"next_id"`
	Accounts []*Account `json:"accounts"`
}

// acctRuntime 是账号的运行态（不落盘）。
type acctRuntime struct {
	nowConn    int
	totalConn  int64
	rejected   int64
	windowAt   time.Time
	windowHits int
}

// Manager 管理代理账号、配额与统计。
type Manager struct {
	mu      sync.Mutex
	path    string
	accts   []*Account
	nextID  int
	run     map[string]*acctRuntime
	targets map[int]map[string]*TargetStat
	dirty   bool
}

var (
	once     sync.Once
	instance *Manager
)

// GetManager 返回进程级代理账号管理器（conf/proxy_accounts.json）。
func GetManager() *Manager {
	once.Do(func() {
		instance = NewManager(commonGetRunPath())
		instance.StartAutoFlush(30 * time.Second)
	})
	return instance
}

// NewManager 在 runPath/conf/proxy_accounts.json 上创建管理器。
func NewManager(runPath string) *Manager {
	m := &Manager{
		path:    filepath.Join(runPath, "conf", "proxy_accounts.json"),
		run:     make(map[string]*acctRuntime),
		targets: make(map[int]map[string]*TargetStat),
	}
	if abs, err := filepath.Abs(m.path); err == nil {
		m.path = abs
	}
	m.load()
	return m
}

func (m *Manager) load() {
	b, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var st store
	if err := json.Unmarshal(b, &st); err != nil {
		return
	}
	m.accts = st.Accounts
	m.nextID = st.NextID
	for _, a := range m.accts {
		if a == nil {
			continue
		}
		// 兼容旧数据：没有期限字段的账号按到期时间推断
		if a.Term == "" {
			a.Term = inferTerm(a.ExpireAt)
		}
		if a.Id >= m.nextID {
			m.nextID = a.Id
		}
	}
}

// renameFile 落盘改名；抽成变量便于测试模拟 Windows 上目标文件被占用。
var renameFile = os.Rename

// renameWithRetry 目标文件被短暂占用（杀毒、索引器、其它句柄）时重试几次。
func renameWithRetry(from, to string) error {
	var err error
	for i := 0; i < 6; i++ {
		if err = renameFile(from, to); err == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return err
}

func (m *Manager) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.path), 0755); err != nil {
		return err
	}
	st := store{NextID: m.nextID, Accounts: m.accts}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		// 临时文件被占用时先删掉重写一次
		_ = os.Remove(tmp)
		if err2 := os.WriteFile(tmp, b, 0600); err2 != nil {
			return err
		}
	}
	if rerr := renameWithRetry(tmp, m.path); rerr != nil {
		// 改名一直被占用时退化为直接覆盖写：失去原子性，但保证数据落盘
		if werr := os.WriteFile(m.path, b, 0600); werr != nil {
			_ = os.Remove(tmp)
			return rerr
		}
		_ = os.Remove(tmp)
	}
	m.dirty = false
	return nil
}

func randomHex(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		// 极端情况下退化为时间戳，保证不 panic
		return hex.EncodeToString([]byte(strconv.FormatInt(time.Now().UnixNano(), 16)))
	}
	return hex.EncodeToString(raw)
}

func hashPassword(salt, plain string) string {
	sum := sha256.Sum256([]byte(salt + ":" + plain))
	return hex.EncodeToString(sum[:])
}

func verifyPassword(a *Account, plain string) bool {
	if a == nil || a.PasswordHash == "" {
		return false
	}
	want := hashPassword(a.Salt, plain)
	return len(want) == len(a.PasswordHash) &&
		subtle.ConstantTimeCompare([]byte(want), []byte(a.PasswordHash)) == 1
}

func runKey(tunnelId int, username string) string {
	return strconv.Itoa(tunnelId) + "|" + username
}

func (m *Manager) findLocked(id int) *Account {
	for _, a := range m.accts {
		if a != nil && a.Id == id {
			return a
		}
	}
	return nil
}

func (m *Manager) findByNameLocked(tunnelId int, username string) *Account {
	for _, a := range m.accts {
		if a != nil && a.TunnelId == tunnelId && a.Username == username {
			return a
		}
	}
	return nil
}

func (m *Manager) runtimeLocked(tunnelId int, username string) *acctRuntime {
	k := runKey(tunnelId, username)
	rt := m.run[k]
	if rt == nil {
		rt = &acctRuntime{}
		m.run[k] = rt
	}
	return rt
}

func (m *Manager) viewLocked(a *Account) View {
	v := View{
		Id:        a.Id,
		TunnelId:  a.TunnelId,
		Username:  a.Username,
		Enabled:   a.Enabled,
		ExpireAt:  a.ExpireAt,
		FlowLimit: a.FlowLimit,
		FlowIn:    a.FlowIn,
		FlowOut:   a.FlowOut,
		MaxConn:   a.MaxConn,
		QPS:       a.QPS,
		Remark:    a.Remark,
		Term:      a.Term,
		CreatedAt: a.CreatedAt,
	}
	v.Expired = a.ExpireAt > 0 && a.ExpireAt <= time.Now().Unix()
	if rt := m.run[runKey(a.TunnelId, a.Username)]; rt != nil {
		v.NowConn = rt.nowConn
		v.TotalConn = rt.totalConn
		v.Rejected = rt.rejected
	}
	return v
}

func (m *Manager) checkDupLocked(tunnelId int, username string, self *Account) error {
	for _, a := range m.accts {
		if a == nil || a == self {
			continue
		}
		if a.TunnelId == tunnelId && a.Username == username {
			return errors.New("该隧道下已存在同名账号")
		}
	}
	return nil
}

func applyInput(a *Account, in Input) {
	a.TunnelId = in.TunnelId
	a.Username = in.Username
	a.Enabled = in.Enabled
	a.ExpireAt = in.ExpireAt
	a.FlowLimit = in.FlowLimit
	a.MaxConn = in.MaxConn
	a.QPS = in.QPS
	a.Remark = in.Remark
	a.Term = in.Term
	if in.Password != "" {
		a.Salt = randomHex(16)
		a.PasswordHash = hashPassword(a.Salt, in.Password)
	}
}

// Save 新增（Id=0）或修改账号，返回账号展示信息。
func (m *Manager) Save(in Input) (View, error) {
	in.Username = strings.TrimSpace(in.Username)
	if in.Username == "" {
		return View{}, errors.New("账号名不能为空")
	}
	if len(in.Username) > 64 {
		return View{}, errors.New("账号名过长")
	}
	if in.TunnelId == 0 {
		return View{}, errors.New("隧道 ID 无效")
	}
	if in.MaxConn < 0 || in.QPS < 0 || in.FlowLimit < 0 {
		return View{}, errors.New("配额参数不能为负数")
	}
	term, err := NormalizeTerm(in.Term, in.ExpireAt)
	if err != nil {
		return View{}, err
	}
	in.Term = term

	m.mu.Lock()
	defer m.mu.Unlock()

	if in.Id > 0 {
		acct := m.findLocked(in.Id)
		if acct == nil {
			return View{}, errors.New("账号不存在")
		}
		if err := m.checkDupLocked(in.TunnelId, in.Username, acct); err != nil {
			return View{}, err
		}
		old := *acct
		oldName := acct.Username
		applyInput(acct, in)
		if err := m.saveLocked(); err != nil {
			*acct = old
			return View{}, err
		}
		if oldName != acct.Username {
			delete(m.run, runKey(acct.TunnelId, oldName))
		}
		return m.viewLocked(acct), nil
	}

	if in.Password == "" {
		return View{}, errors.New("新建账号必须填写密码")
	}
	if err := m.checkDupLocked(in.TunnelId, in.Username, nil); err != nil {
		return View{}, err
	}
	acct := &Account{CreatedAt: time.Now().Unix()}
	applyInput(acct, in)
	if m.nextID <= 0 {
		m.nextID = 1
	}
	acct.Id = m.nextID
	m.nextID++
	m.accts = append(m.accts, acct)
	if err := m.saveLocked(); err != nil {
		m.accts = m.accts[:len(m.accts)-1]
		m.nextID--
		return View{}, err
	}
	return m.viewLocked(acct), nil
}

// List 返回全部账号（含运行态统计），按 ID 升序。
func (m *Manager) List() []View {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]View, 0, len(m.accts))
	for _, a := range m.accts {
		if a != nil {
			out = append(out, m.viewLocked(a))
		}
	}
	return out
}

// ListByTunnel 返回指定隧道的账号。
func (m *Manager) ListByTunnel(tunnelId int) []View {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]View, 0)
	for _, a := range m.accts {
		if a != nil && a.TunnelId == tunnelId {
			out = append(out, m.viewLocked(a))
		}
	}
	return out
}

// CountByTunnel 统计指定隧道的账号数量。
func (m *Manager) CountByTunnel(tunnelId int) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, a := range m.accts {
		if a != nil && a.TunnelId == tunnelId {
			n++
		}
	}
	return n
}

// Get 返回指定账号的展示信息。
func (m *Manager) Get(id int) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	acct := m.findLocked(id)
	if acct == nil {
		return View{}, errors.New("账号不存在")
	}
	return m.viewLocked(acct), nil
}

// SetEnabled 启用/停用账号；不做期限与到期校验，已到期的短期账号也能停用。
func (m *Manager) SetEnabled(id int, enabled bool) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	acct := m.findLocked(id)
	if acct == nil {
		return View{}, errors.New("账号不存在")
	}
	old := acct.Enabled
	acct.Enabled = enabled
	if err := m.saveLocked(); err != nil {
		acct.Enabled = old
		return View{}, err
	}
	return m.viewLocked(acct), nil
}

// Delete 删除指定账号。
func (m *Manager) Delete(id int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, a := range m.accts {
		if a != nil && a.Id == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("账号不存在")
	}
	old := append([]*Account(nil), m.accts...)
	m.accts = append(m.accts[:idx], m.accts[idx+1:]...)
	if err := m.saveLocked(); err != nil {
		m.accts = old
		return err
	}
	return nil
}

// DeleteByTunnel 删除指定隧道的全部账号（隧道被删除时调用）。
func (m *Manager) DeleteByTunnel(tunnelId int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := append([]*Account(nil), m.accts...)
	kept := make([]*Account, 0, len(m.accts))
	for _, a := range m.accts {
		if a == nil || a.TunnelId != tunnelId {
			kept = append(kept, a)
		}
	}
	m.accts = kept
	if err := m.saveLocked(); err != nil {
		m.accts = old
		return err
	}
	delete(m.targets, tunnelId)
	for k := range m.run {
		if strings.HasPrefix(k, strconv.Itoa(tunnelId)+"|") {
			delete(m.run, k)
		}
	}
	return nil
}

// Auth 校验账号密码与可用状态（停用/到期），不占用并发配额。
func (m *Manager) Auth(tunnelId int, username, password string) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	acct := m.findByNameLocked(tunnelId, username)
	if acct == nil {
		return View{}, ErrNoAccount
	}
	if !acct.Enabled {
		return View{}, ErrDisabled
	}
	if acct.ExpireAt > 0 && acct.ExpireAt <= time.Now().Unix() {
		return View{}, ErrExpired
	}
	if !verifyPassword(acct, password) {
		return View{}, ErrBadCredential
	}
	return m.viewLocked(acct), nil
}

// Flush 把累计流量落盘。
func (m *Manager) Flush() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.dirty {
		return nil
	}
	return m.saveLocked()
}

// StartAutoFlush 启动定时落盘协程（流量计数器）。
func (m *Manager) StartAutoFlush(interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			_ = m.Flush()
		}
	}()
}
