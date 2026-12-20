package hostguard

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"ehang.io/nps/lib/common"
)

// Host ACLL 模式
const (
	IPACLOff   = 0
	IPACLWhite = 1
	IPACLBlack = 2
)

// HostRules 是单条域名主机的访问控制规则（与 file.Host 字段一一对应）。
type HostRules struct {
	HostId            int
	IPACLMode         int
	IPACL             string
	DenyUA            string
	RefererWhitelist  string
	RefererCheckEmpty bool
	RateLimitQPS      int
}

// Decision 是访问控制判定结果。
type Decision struct {
	Allow  bool
	Status int
	Reason string
}

var allowDecision = Decision{Allow: true}

// EvaluateRequest 依次检查 IP 黑白名单、UA 拒绝正则、Referer 白名单与每 IP QPS 限速。
func EvaluateRequest(r HostRules, ip, ua, referer string, now time.Time) Decision {
	// 1. IP 黑白名单
	if r.IPACLMode == IPACLWhite || r.IPACLMode == IPACLBlack {
		if entries := common.ParseProxyACLEntries(r.IPACL); len(entries) > 0 {
			acl := common.ParseProxyACL(r.IPACL)
			hit := acl.Allows(ip)
			if r.IPACLMode == IPACLWhite && !hit {
				return Decision{Status: 403, Reason: "IP 不在主机白名单内"}
			}
			if r.IPACLMode == IPACLBlack && hit {
				return Decision{Status: 403, Reason: "IP 在主机黑名单内"}
			}
		}
	}
	// 2. User-Agent 拒绝正则
	if strings.TrimSpace(r.DenyUA) != "" && matchLineList(r.DenyUA, ua) {
		return Decision{Status: 403, Reason: "User-Agent 被拦截"}
	}
	// 3. Referer 白名单 / 防盗链
	if strings.TrimSpace(r.RefererWhitelist) != "" || r.RefererCheckEmpty {
		if strings.TrimSpace(referer) == "" {
			if r.RefererCheckEmpty {
				return Decision{Status: 403, Reason: "缺少 Referer（防盗链）"}
			}
		} else if strings.TrimSpace(r.RefererWhitelist) != "" {
			if !refererAllowed(r.RefererWhitelist, referer) {
				return Decision{Status: 403, Reason: "Referer 不在白名单内"}
			}
		}
	}
	// 4. 每 IP 请求频率限制
	if r.RateLimitQPS > 0 && !limiter.allow(r.HostId, ip, r.RateLimitQPS, now) {
		return Decision{Status: 429, Reason: "请求过于频繁"}
	}
	return allowDecision
}

var regexCache sync.Map // pattern -> *regexp.Regexp (nil 表示编译失败)

func compilePattern(pattern string) *regexp.Regexp {
	if v, ok := regexCache.Load(pattern); ok {
		if re, ok2 := v.(*regexp.Regexp); ok2 {
			return re
		}
		return nil
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		regexCache.Store(pattern, (*regexp.Regexp)(nil))
		return nil
	}
	regexCache.Store(pattern, re)
	return re
}

// matchLineList 判断 value 是否命中由多行正则组成的列表；非法正则按普通子串处理。
func matchLineList(raw, value string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if re := compilePattern(line); re != nil {
			if re.MatchString(value) {
				return true
			}
		} else if strings.Contains(strings.ToLower(value), strings.ToLower(line)) {
			return true
		}
	}
	return false
}

func refererAllowed(raw, referer string) bool {
	host := ""
	if u, err := url.Parse(strings.TrimSpace(referer)); err == nil {
		host = strings.ToLower(u.Hostname())
	} else {
		host = strings.ToLower(strings.TrimSpace(referer))
	}
	if host == "" {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "re:") {
			pat := strings.TrimSpace(line[3:])
			if re := compilePattern(pat); re != nil && re.MatchString(referer) {
				return true
			}
			continue
		}
		if strings.Contains(line, "://") {
			if strings.HasPrefix(strings.ToLower(referer), strings.ToLower(strings.TrimSuffix(line, "*"))) {
				return true
			}
			continue
		}
		pat := strings.ToLower(line)
		if pat == host {
			return true
		}
		// 允许不带协议的主机通配符，如 *.example.com
		if strings.Contains(pat, "*") {
			if ok, err := path.Match(pat, host); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// ---- 每 IP QPS 限速器（固定 1 秒窗口）----

type rateWindow struct {
	sec   int64
	count int
}

type qpsLimiter struct {
	mu   sync.Mutex
	seen map[string]*rateWindow
}

var limiter = &qpsLimiter{seen: make(map[string]*rateWindow)}

func (l *qpsLimiter) allow(hostId int, ip string, qps int, now time.Time) bool {
	sec := now.Unix()
	key := itoa(hostId) + "|" + ip
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.seen) > 20000 {
		for k, w := range l.seen {
			if sec-w.sec > 2 {
				delete(l.seen, k)
			}
		}
	}
	w, ok := l.seen[key]
	if !ok || w.sec != sec {
		l.seen[key] = &rateWindow{sec: sec, count: 1}
		return qps >= 1
	}
	if w.count >= qps {
		return false
	}
	w.count++
	return true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ResetLimiter 清空限速状态（主要用于测试）。
func ResetLimiter() {
	limiter.mu.Lock()
	limiter.seen = make(map[string]*rateWindow)
	limiter.mu.Unlock()
}

// ---- 安全响应头 ----

// SecurityHeaderPresets 是可选的安全响应头模板。
var SecurityHeaderPresets = map[string]string{
	"basic": "X-Content-Type-Options: nosniff\nX-Frame-Options: SAMEORIGIN\nReferrer-Policy: strict-origin-when-cross-origin",
	"strict": "Strict-Transport-Security: max-age=31536000; includeSubDomains\nX-Content-Type-Options: nosniff\nX-Frame-Options: DENY\nReferrer-Policy: no-referrer\nPermissions-Policy: geolocation=(), camera=(), microphone=()\nCross-Origin-Opener-Policy: same-origin",
}

// ParseHeaders 解析多行 "Name: Value" 格式的响应头，忽略空行与非法行。
func ParseHeaders(raw string) [][2]string {
	var out [][2]string
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		out = append(out, [2]string{name, val})
	}
	return out
}

// ApplyResponseHeaders 将解析后的安全响应头写入 http.Header。
func ApplyResponseHeaders(set func(key, value string), raw string) {
	for _, kv := range ParseHeaders(raw) {
		set(kv[0], kv[1])
	}
}
