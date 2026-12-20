package apitoken

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ehang.io/nps/lib/proxyauth"
)

// 权限范围：readwrite 可调用全部接口，readonly 只能调用查询接口。
const (
	ScopeReadWrite = "readwrite"
	ScopeReadOnly  = "readonly"
)

var (
	ErrTokenInvalid  = errors.New("API Token 不存在或无效")
	ErrTokenExpired  = errors.New("API Token 已过期")
	ErrTokenIPDenied = errors.New("API Token 来源 IP 不在白名单内")
	ErrTokenReadOnly = errors.New("API Token 为只读权限，不能执行写操作")
)

// nowUnix 当前时间（测试可替换）。
var nowUnix = func() int64 { return time.Now().Unix() }

// Token 是保存到磁盘的 API Token 记录（只保存哈希，不保存明文）。
type Token struct {
	Id          int    `json:"id"`
	Name        string `json:"name"`
	Prefix      string `json:"prefix"`
	Hash        string `json:"hash"`
	Scope       string `json:"scope"`
	ExpireAt    int64  `json:"expire_at,omitempty"`
	IPWhitelist string `json:"ip_whitelist,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	LastUsedAt  int64  `json:"last_used_at,omitempty"`
	LastIP      string `json:"last_ip,omitempty"`
}

// View 是对外展示的 Token 信息（不含哈希）。
type View struct {
	Id          int    `json:"id"`
	Name        string `json:"name"`
	Prefix      string `json:"prefix"`
	Scope       string `json:"scope"`
	ExpireAt    int64  `json:"expire_at"`
	IPWhitelist string `json:"ip_whitelist"`
	CreatedAt   int64  `json:"created_at"`
	LastUsedAt  int64  `json:"last_used_at,omitempty"`
	LastIP      string `json:"last_ip,omitempty"`
	Expired     bool   `json:"expired"`
}

// CanWrite 是否具备写权限（只读 Token 只能调用查询接口）。
func (v View) CanWrite() bool { return v.Scope != ScopeReadOnly }

// IsReadOnly 是否只读 Token。
func (v View) IsReadOnly() bool { return v.Scope == ScopeReadOnly }

// Options 创建 Token 的参数。
type Options struct {
	Name        string
	Scope       string // readonly / readwrite，留空视为 readwrite
	ExpireAt    int64  // Unix 秒，0 表示永不过期
	IPWhitelist string // 每行一个 IP 或 CIDR，留空表示不限制来源
}

// UpdateOptions 修改 Token 的参数；nil 字段表示保持不变。
type UpdateOptions struct {
	Name        *string
	Scope       *string
	ExpireAt    *int64
	IPWhitelist *string
}

type store struct {
	NextID int     `json:"next_id"`
	Tokens []Token `json:"tokens"`
}

// Manager 管理用于免登录调用管理接口的 API Token。
type Manager struct {
	mu     sync.Mutex
	path   string
	tokens []Token
	nextID int
}

var (
	once     sync.Once
	instance *Manager
)

// GetManager 返回进程级 API Token 管理器。
func GetManager() *Manager {
	once.Do(func() {
		instance = NewManager(commonRunPath())
	})
	return instance
}

func commonRunPath() string {
	return commonGetRunPath()
}

// NewManager 在 runPath/conf/api_tokens.json 上创建管理器。
func NewManager(runPath string) *Manager {
	m := &Manager{path: filepath.Join(runPath, "conf", "api_tokens.json")}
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
	m.tokens = st.Tokens
	m.nextID = st.NextID
	for i := range m.tokens {
		// 兼容旧数据：没有 scope 的按读写处理
		if m.tokens[i].Scope == "" {
			m.tokens[i].Scope = ScopeReadWrite
		}
		// next_id 丢失时按已有 ID 推算，避免 ID 复用
		if m.tokens[i].Id >= m.nextID {
			m.nextID = m.tokens[i].Id + 1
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
	st := store{NextID: m.nextID, Tokens: m.tokens}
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
	return nil
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func isExpired(t Token) bool {
	return t.ExpireAt > 0 && t.ExpireAt <= nowUnix()
}

func viewOf(t Token) View {
	return View{
		Id:          t.Id,
		Name:        t.Name,
		Prefix:      t.Prefix,
		Scope:       t.Scope,
		ExpireAt:    t.ExpireAt,
		IPWhitelist: t.IPWhitelist,
		CreatedAt:   t.CreatedAt,
		LastUsedAt:  t.LastUsedAt,
		LastIP:      t.LastIP,
		Expired:     isExpired(t),
	}
}

// NormalizeScope 归一化权限范围；留空视为读写。
func NormalizeScope(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", ScopeReadWrite:
		return ScopeReadWrite, nil
	case ScopeReadOnly:
		return ScopeReadOnly, nil
	}
	return "", fmt.Errorf("权限范围无效：%s（只支持 readonly 或 readwrite）", s)
}

// normalizeIPWhitelist 校验并归一化来源 IP 白名单：只允许 IP 与 CIDR，注释行与空行会被丢弃。
func normalizeIPWhitelist(raw string) (string, error) {
	raw = strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	out := make([]string, 0, 4)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if _, cidr, err := net.ParseCIDR(line); err == nil && cidr != nil {
			out = append(out, cidr.String())
			continue
		}
		if ip := net.ParseIP(strings.Trim(line, "[]")); ip != nil {
			out = append(out, ip.String())
			continue
		}
		return "", fmt.Errorf("来源 IP 白名单条目无效：%s（只支持 IP 或 CIDR）", line)
	}
	return strings.Join(out, "\n"), nil
}

func validateExpireAt(expireAt int64) error {
	if expireAt != 0 && expireAt <= nowUnix() {
		return errors.New("到期时间必须晚于当前时间")
	}
	return nil
}

func validateName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("请填写 Token 名称")
	}
	if len(name) > 64 {
		return "", errors.New("Token 名称过长")
	}
	return name, nil
}

// Create 生成一个新的 API Token，返回创建结果和仅显示一次的明文 Token。
func (m *Manager) Create(opts Options) (View, string, error) {
	name, err := validateName(opts.Name)
	if err != nil {
		return View{}, "", err
	}
	scope, err := NormalizeScope(opts.Scope)
	if err != nil {
		return View{}, "", err
	}
	if err := validateExpireAt(opts.ExpireAt); err != nil {
		return View{}, "", err
	}
	whitelist, err := normalizeIPWhitelist(opts.IPWhitelist)
	if err != nil {
		return View{}, "", err
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return View{}, "", err
	}
	plain := "nps_" + hex.EncodeToString(raw)
	prefix := plain[:12] + "…"
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nextID <= 0 {
		m.nextID = 1
	}
	t := Token{
		Id:          m.nextID,
		Name:        name,
		Prefix:      prefix,
		Hash:        hashToken(plain),
		Scope:       scope,
		ExpireAt:    opts.ExpireAt,
		IPWhitelist: whitelist,
		CreatedAt:   nowUnix(),
	}
	m.tokens = append(m.tokens, t)
	m.nextID++
	if err := m.saveLocked(); err != nil {
		m.tokens = m.tokens[:len(m.tokens)-1]
		m.nextID--
		return View{}, "", err
	}
	return viewOf(t), plain, nil
}

// Update 修改已有 Token；未提供的字段保持不变。
func (m *Manager) Update(id int, opts UpdateOptions) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i := range m.tokens {
		if m.tokens[i].Id == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return View{}, errors.New("Token 不存在")
	}
	old := m.tokens[idx]
	next := old
	if opts.Name != nil {
		name, err := validateName(*opts.Name)
		if err != nil {
			return View{}, err
		}
		next.Name = name
	}
	if opts.Scope != nil {
		scope, err := NormalizeScope(*opts.Scope)
		if err != nil {
			return View{}, err
		}
		next.Scope = scope
	}
	if opts.ExpireAt != nil {
		if err := validateExpireAt(*opts.ExpireAt); err != nil {
			return View{}, err
		}
		next.ExpireAt = *opts.ExpireAt
	}
	if opts.IPWhitelist != nil {
		whitelist, err := normalizeIPWhitelist(*opts.IPWhitelist)
		if err != nil {
			return View{}, err
		}
		next.IPWhitelist = whitelist
	}
	m.tokens[idx] = next
	if err := m.saveLocked(); err != nil {
		m.tokens[idx] = old
		return View{}, err
	}
	return viewOf(next), nil
}

// List 返回全部 Token 的展示信息。
func (m *Manager) List() []View {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]View, 0, len(m.tokens))
	for _, t := range m.tokens {
		out = append(out, viewOf(t))
	}
	return out
}

// Delete 删除指定 Token。
func (m *Manager) Delete(id int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, t := range m.tokens {
		if t.Id == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("Token 不存在")
	}
	old := append([]Token(nil), m.tokens...)
	m.tokens = append(m.tokens[:idx], m.tokens[idx+1:]...)
	if err := m.saveLocked(); err != nil {
		m.tokens = old
		return err
	}
	return nil
}

// VerifyView 校验明文 Token（存在性、有效期、来源 IP），成功时更新最近使用时间与来源 IP。
func (m *Manager) VerifyView(plain, ip string) (View, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		return View{}, ErrTokenInvalid
	}
	h := hashToken(plain)
	m.mu.Lock()
	defer m.mu.Unlock()
	matched := -1
	for i, t := range m.tokens {
		if len(t.Hash) == len(h) && subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h)) == 1 {
			matched = i
			break
		}
	}
	if matched < 0 {
		return View{}, ErrTokenInvalid
	}
	if isExpired(m.tokens[matched]) {
		return View{}, ErrTokenExpired
	}
	if !proxyauth.AllowSourceIP(m.tokens[matched].IPWhitelist, ip) {
		return View{}, ErrTokenIPDenied
	}
	m.tokens[matched].LastUsedAt = nowUnix()
	m.tokens[matched].LastIP = ip
	_ = m.saveLocked()
	return viewOf(m.tokens[matched]), nil
}

// Verify 校验明文 Token 是否可用（存在、未过期、来源 IP 命中白名单）。
func (m *Manager) Verify(plain, ip string) bool {
	_, err := m.VerifyView(plain, ip)
	return err == nil
}
