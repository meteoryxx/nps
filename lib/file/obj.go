package file

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/rate"
	"github.com/pkg/errors"
)

type Flow struct {
	ExportFlow int64
	InletFlow  int64
	FlowLimit  int64
	sync.RWMutex
}

func (s *Flow) Add(in, out int64) {
	s.Lock()
	defer s.Unlock()
	s.InletFlow += int64(in)
	s.ExportFlow += int64(out)
}

type Config struct {
	U        string
	P        string
	Compress bool
	Crypt    bool
}

type Client struct {
	Cnf             *Config
	Id              int        //id
	VerifyKey       string     //verify key
	Addr            string     // client egress address as seen by server (RemoteAddr)
	LocalAddr       string     // client private/LAN addresses reported by npc
	Remark          string     //remark
	Status          bool       //is allow connect
	IsConnect       bool       //is the client connect
	RateLimit       int        //rate /kb
	Flow            *Flow      //flow setting
	Rate            *rate.Rate //rate limit
	NoStore         bool       //no store to file
	NoDisplay       bool       //no display on web
	MaxConn         int        //the max connection num of client allow
	NowConn         int32      //the connection num of now
	WebUserName     string     //the username of web login
	WebPassword     string     //the password of web login
	ConfigConnAllow bool       //is allow connected by config file
	MaxTunnelNum    int
	Version         string
	BlackIpList     AccessList // 客户端级IP黑名单
	MacList         AccessList // MAC白名单，客户端上报MAC后校验
	MacAddress      string     // 客户端最近一次上报的MAC地址
	CreateTime      string
	LastOnlineTime  string
	ExpireTime      string // 到期时间,留空表示永不过期,格式 2006-01-02 15:04:05
	sync.RWMutex
}

func NewClient(vKey string, noStore bool, noDisplay bool) *Client {
	return &Client{
		Cnf:       new(Config),
		Id:        0,
		VerifyKey: vKey,
		Addr:      "",
		LocalAddr: "",
		Remark:    "",
		Status:    true,
		IsConnect: false,
		RateLimit: 0,
		Flow:      new(Flow),
		Rate:      nil,
		NoStore:   noStore,
		RWMutex:   sync.RWMutex{},
		NoDisplay: noDisplay,
	}
}

func (s *Client) CutConn() {
	atomic.AddInt32(&s.NowConn, 1)
}

func (s *Client) AddConn() {
	atomic.AddInt32(&s.NowConn, -1)
}

func (s *Client) GetConn() bool {
	if s.MaxConn == 0 || int(s.NowConn) < s.MaxConn {
		s.CutConn()
		return true
	}
	return false
}

func (s *Client) HasTunnel(t *Tunnel) (exist bool) {
	GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*Tunnel)
		if v.Client.Id == s.Id && v.Port == t.Port && t.Port != 0 {
			exist = true
			return false
		}
		return true
	})
	return
}

func (s *Client) GetTunnelNum() (num int) {
	GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*Tunnel)
		if v.Client.Id == s.Id {
			num++
		}
		return true
	})

	GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		if v.Client.Id == s.Id {
			num++
		}
		return true
	})
	return
}

func (s *Client) HasHost(h *Host) bool {
	var has bool
	GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		if v.Client.Id == s.Id && v.Host == h.Host && h.Location == v.Location {
			has = true
			return false
		}
		return true
	})
	return has
}

type Tunnel struct {
	Id           int
	Port         int
	ServerIp     string
	Mode         string
	Status       bool
	RunStatus    bool
	Client       *Client
	Ports        string
	Flow         *Flow
	Password     string
	Remark       string
	TargetAddr   string
	NoStore      bool
	IsHttp       bool
	LocalPath    string
	StripPre     string
	Target       *Target
	MultiAccount *MultiAccount
	Health
	BypassGlobalPassword bool   `json:"bypass_global_password"` // 是否绕过全局密码验证
	DestAclMode          int    `json:"dest_acl_mode"`          // 目标地址 ACL 模式：0=关闭 1=白名单 2=黑名单
	DestAcl              string `json:"dest_acl"`               // 目标地址 ACL 条目（每行一个，支持 IP/CIDR/域名/通配符）
	ProxyIPWhitelist     string `json:"proxy_ip_whitelist"`     // 代理来源 IP 白名单（每行一个 IP/CIDR，空=不限制）
	ProxyAllowPrivate    bool   `json:"proxy_allow_private"`    // 服务端出网代理是否允许访问内网/回环地址
	destAclCache         *destAclCache
	sync.RWMutex
}

// 目标 ACL 模式常量
const (
	AclOff   = 0 // 关闭
	AclWhite = 1 // 白名单（默认拒绝）
	AclBlack = 2 // 黑名单（默认允许）
)

// destAclCache 缓存解析后的 ACL，避免每次连接重复解析
type destAclCache struct {
	raw string
	acl *common.ProxyACL
}

// AllowsDestination 判断目标地址是否允许访问（按隧道级目标 ACL 配置）。
// DestAclMode 为 0 或列表为空时始终允许（向后兼容）。
func (s *Tunnel) AllowsDestination(addr string) bool {
	if s == nil || s.DestAclMode == AclOff || s.DestAcl == "" {
		return true
	}
	s.Lock()
	if s.destAclCache == nil || s.destAclCache.raw != s.DestAcl {
		s.destAclCache = &destAclCache{raw: s.DestAcl, acl: common.ParseProxyACL(s.DestAcl)}
	}
	acl := s.destAclCache.acl
	s.Unlock()

	if acl == nil || !acl.Enabled() {
		return true
	}
	allowed := acl.Allows(addr)
	if s.DestAclMode == AclWhite {
		return allowed
	}
	// 黑名单模式：命中则拒绝
	return !allowed
}

type Health struct {
	HealthCheckTimeout  int
	HealthMaxFail       int
	HealthCheckInterval int
	HealthNextTime      time.Time
	HealthMap           map[string]int
	HttpHealthUrl       string
	HealthRemoveArr     []string
	HealthCheckType     string
	HealthCheckTarget   string
	sync.RWMutex
}

type Host struct {
	Id           int
	Host         string //host
	HeaderChange string //header change
	HostChange   string //host change
	Location     string //url router
	Remark       string //remark
	Scheme       string //http https all
	CertId       int    `json:"cert_id"` // 绑定的托管证书ID（0=使用下方手动证书/客户端证书）
	CertFilePath string
	KeyFilePath  string
	NoStore      bool
	IsClose      bool
	AutoHttps    bool   // 自动https
	PathRewrite  string `json:"path_rewrite"` // 路径重写：将 Location 前缀替换为该值
	RedirectURL  string `json:"redirect_url"` // 307 重定向目标，支持 {host} {path} 变量
	// 安全响应头（多行 "Name: Value"）
	SecurityHeaders string `json:"security_headers"`
	// 主机级访问控制
	IPACLMode            int    `json:"ip_acl_mode"`       // 0=关闭 1=白名单 2=黑名单
	IPACL                string `json:"ip_acl"`            // 每行一个 IP/CIDR
	DenyUA               string `json:"deny_ua"`           // 每行一个正则，命中则拒绝
	RefererWhitelist     string `json:"referer_whitelist"` // 每行一个主机通配符或 re: 正则
	RefererCheckEmpty    bool   `json:"referer_check_empty"`
	RateLimitQPS         int    `json:"rate_limit_qps"` // 每 IP 每秒请求数上限，0=不限
	EnableHTTP2          bool   `json:"enable_http2"`   // HTTPS 监听启用 HTTP/2 + gRPC
	Flow                 *Flow
	Client               *Client
	Target               *Target //目标
	Health               `json:"-"`
	BypassGlobalPassword bool `json:"bypass_global_password"` // 是否绕过全局密码验证
	sync.RWMutex
}

type Target struct {
	nowIndex   int
	TargetStr  string
	TargetArr  []string
	LocalProxy bool
	failUntil  map[string]time.Time // 被动健康检查：目标失败后的冷却截止时间
	sync.RWMutex
}

// MarkFailure 标记某个后端目标连接失败，冷却期（30 秒）内优先选择其他目标。
func (s *Target) MarkFailure(addr string) {
	if addr == "" {
		return
	}
	s.Lock()
	if s.failUntil == nil {
		s.failUntil = make(map[string]time.Time)
	}
	s.failUntil[addr] = time.Now().Add(30 * time.Second)
	s.Unlock()
}

// MarkSuccess 标记目标连接成功，清除失败冷却。
func (s *Target) MarkSuccess(addr string) {
	if addr == "" {
		return
	}
	s.Lock()
	delete(s.failUntil, addr)
	s.Unlock()
}

// FailureSnapshot 返回当前处于冷却期的目标（用于诊断展示）。
func (s *Target) FailureSnapshot() []string {
	s.Lock()
	defer s.Unlock()
	now := time.Now()
	var out []string
	for addr, until := range s.failUntil {
		if until.After(now) {
			out = append(out, addr)
		}
	}
	return out
}

type MultiAccount struct {
	AccountMap map[string]string // multi account and pwd
}

func (s *Target) GetRandomTarget() (string, error) {
	s.Lock()
	defer s.Unlock()
	if s.TargetArr == nil {
		arr := strings.Split(s.TargetStr, "\n")
		s.TargetArr = make([]string, 0, len(arr))
		for _, v := range arr {
			v = strings.TrimSpace(strings.TrimRight(v, "\r"))
			if v != "" {
				s.TargetArr = append(s.TargetArr, v)
			}
		}
	}
	n := len(s.TargetArr)
	if n == 0 {
		return "", errors.New("all inward-bending targets are offline")
	}
	now := time.Now()
	// 优先在未处于故障冷却期的目标之间轮询
	for i := 0; i < n; i++ {
		if s.nowIndex >= n-1 {
			s.nowIndex = -1
		}
		s.nowIndex++
		addr := s.TargetArr[s.nowIndex]
		if len(s.failUntil) > 0 {
			if until, ok := s.failUntil[addr]; ok && until.After(now) {
				continue
			}
		}
		return addr, nil
	}
	// 全部处于冷却期：退回到轮询，避免服务完全不可用
	if s.nowIndex >= n-1 {
		s.nowIndex = -1
	}
	s.nowIndex++
	return s.TargetArr[s.nowIndex], nil
}
