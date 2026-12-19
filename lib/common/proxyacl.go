package common

import (
	"net"
	"sort"
	"strings"
)

// ProxyACL 代理目标地址 ACL 匹配器（用于隧道级目标黑白名单）。
// Entries 非空时启用；白名单模式默认拒绝，黑名单模式默认允许。
//
// 条目格式（每行一个）：
//   - IP:        1.2.3.4, 2001:db8::1
//   - CIDR:      10.0.0.0/8, 2001:db8::/32
//   - 域名:      example.com
//   - 精确条目:  1.2.3.4:8080, example.com:443, [2001:db8::1]:443
//     （含端口的条目只匹配该 IP/域名 + 该端口；不含端口的条目匹配任意端口）
//   - 通配符:    *.example.com  （仅子域名，不含 example.com 本身）
//   - 通配符:    *example.com   （含 example.com 及其子域名）
type ProxyACL struct {
	Entries []string

	ExactIPs  map[string]struct{} // ip.String() => {}
	CIDRs     []*net.IPNet
	Hostnames map[string]struct{} // 精确域名（小写）

	// host:port 精确条目（key="host:port" 归一化小写）
	ExactEndpoints map[string]struct{}

	// ".a.com" => 仅子域名（来自 "*.a.com"）
	// "a.com"  => 含根域名 + 子域名（来自 "*a.com"）
	WildcardSuffixes []string
}

// ParseProxyACLEntries 解析换行分隔的文本，去除空白并转小写。
// 以 '#' 或 ';' 开头的行视为注释。
func ParseProxyACLEntries(raw string) []string {
	if raw == "" {
		return nil
	}

	raw = strings.ReplaceAll(raw, "：", ":")
	raw = strings.ReplaceAll(raw, "\r\n", "\n")

	lines := strings.Split(raw, "\n")
	entries := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		entries = append(entries, strings.ToLower(line))
	}
	return entries
}

// ParseProxyACL 从原始文本构建匹配器。
// 注意：不做 DNS 解析；域名条目仅按域名/通配符规则匹配。
func ParseProxyACL(raw string) *ProxyACL {
	entries := ParseProxyACLEntries(raw)
	if len(entries) == 0 {
		return &ProxyACL{}
	}

	acl := &ProxyACL{
		Entries: entries,
	}

	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}

		// CIDR：包含 '/' 仅按 CIDR 处理，非法则跳过
		if strings.Contains(e, "/") {
			_, cidr, err := net.ParseCIDR(e)
			if err == nil && cidr != nil {
				acl.CIDRs = append(acl.CIDRs, cidr)
			}
			continue
		}

		// 通配符
		if strings.HasPrefix(e, "*") {
			subOnly := strings.HasPrefix(e, "*.")
			suffixRaw := strings.TrimPrefix(e, "*")
			if subOnly {
				suffixRaw = strings.TrimPrefix(e, "*.")
			}
			suffixRaw = strings.TrimSpace(suffixRaw)

			suffix, ok := normalizeHostToken(suffixRaw)
			if !ok || suffix == "" {
				continue
			}

			if subOnly {
				acl.WildcardSuffixes = append(acl.WildcardSuffixes, "."+suffix)
			} else {
				acl.WildcardSuffixes = append(acl.WildcardSuffixes, suffix)
			}
			continue
		}

		// IP / 域名 / host:port 精确条目
		// 含端口的条目（IPv4:port 或 [IPv6]:port）存入 ExactEndpoints，
		// 仅匹配该 host+port 组合；其余按 host 匹配任意端口
		if hp, ok := parseHostPortToken(e); ok {
			if acl.ExactEndpoints == nil {
				acl.ExactEndpoints = make(map[string]struct{})
			}
			acl.ExactEndpoints[hp] = struct{}{}
			continue
		}

		host, ok := normalizeHostToken(e)
		if !ok || host == "" {
			continue
		}

		if ip := net.ParseIP(host); ip != nil {
			if acl.ExactIPs == nil {
				acl.ExactIPs = make(map[string]struct{})
			}
			acl.ExactIPs[ip.String()] = struct{}{}
			continue
		}

		if acl.Hostnames == nil {
			acl.Hostnames = make(map[string]struct{})
		}
		acl.Hostnames[host] = struct{}{}
	}

	// 后缀按长度降序，长后缀优先匹配
	if len(acl.WildcardSuffixes) > 1 {
		sort.Slice(acl.WildcardSuffixes, func(i, j int) bool {
			return len(acl.WildcardSuffixes[i]) > len(acl.WildcardSuffixes[j])
		})
	}

	if len(acl.ExactIPs) == 0 {
		acl.ExactIPs = nil
	}
	if len(acl.ExactEndpoints) == 0 {
		acl.ExactEndpoints = nil
	}
	if len(acl.Hostnames) == 0 {
		acl.Hostnames = nil
	}
	if len(acl.CIDRs) == 0 {
		acl.CIDRs = nil
	}
	if len(acl.WildcardSuffixes) == 0 {
		acl.WildcardSuffixes = nil
	}

	return acl
}

func (a *ProxyACL) Enabled() bool {
	return a != nil && len(a.Entries) > 0
}

// Allows 判断目标地址是否被 ACL 允许。
// addr 可以是 "host:port"、"[ipv6]:port"、"host" 等形式。
func (a *ProxyACL) Allows(addr string) bool {
	if a == nil || len(a.Entries) == 0 {
		return false
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}

	host := normalizeAclHost(addr)
	if host == "" {
		return false
	}

	// host:port 精确条目优先匹配（目标 addr 含端口时）
	if a.ExactEndpoints != nil && strings.Contains(addr, ":") {
		if key, ok := endpointKey(addr); ok {
			if _, ok := a.ExactEndpoints[key]; ok {
				return true
			}
		}
	}

	if ip := net.ParseIP(host); ip != nil {
		if a.ExactIPs != nil {
			if _, ok := a.ExactIPs[ip.String()]; ok {
				return true
			}
		}
		for _, cidr := range a.CIDRs {
			if cidr != nil && cidr.Contains(ip) {
				return true
			}
		}
		return false
	}

	if a.Hostnames != nil {
		if _, ok := a.Hostnames[host]; ok {
			return true
		}
	}

	for _, suf := range a.WildcardSuffixes {
		if suf == "" {
			continue
		}
		// "*.a.com" => ".a.com"（仅子域名）
		if suf[0] == '.' {
			if len(host) > len(suf) && strings.HasSuffix(host, suf) {
				return true
			}
			continue
		}
		// "*a.com" => "a.com"（含根域名 + 子域名）
		if host == suf {
			return true
		}
		if len(host) > len(suf) && strings.HasSuffix(host, suf) {
			prev := len(host) - len(suf) - 1
			if prev >= 0 && host[prev] == '.' {
				return true
			}
		}
	}

	return false
}

// normalizeHostToken 归一化条目 token 为不含端口的主机/IP。
func normalizeHostToken(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", false
	}
	if strings.ContainsAny(s, "?#") {
		return "", false
	}
	if strings.Contains(s, "/") {
		return "", false
	}

	h := normalizeAclHost(s)
	if h == "" {
		return "", false
	}
	return h, true
}

// parseHostPortToken 判断条目是否为明确的 host:port 形式，
// 是则返回归一化的 "host:port" key。
// 仅接受 IPv4:port 与 [IPv6]:port；裸 IPv6（多个冒号无括号）不算 host:port。
func parseHostPortToken(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t\r\n?#") || strings.Contains(s, "/") {
		return "", false
	}
	if strings.HasPrefix(s, "[") {
		// [ipv6]:port
		i := strings.Index(s, "]")
		if i <= 0 || i == len(s)-1 || s[i+1] != ':' {
			return "", false
		}
		host := s[1:i]
		port := s[i+2:]
		ip := net.ParseIP(host)
		if ip == nil || port == "" {
			return "", false
		}
		return net.JoinHostPort(ip.String(), port), true
	}
	// IPv4:port / domain:port：恰好一个冒号
	if strings.Count(s, ":") == 1 {
		host, port, err := net.SplitHostPort(s)
		if err != nil || host == "" || port == "" {
			return "", false
		}
		// 端口必须全数字
		for _, c := range port {
			if c < '0' || c > '9' {
				return "", false
			}
		}
		if ip := net.ParseIP(host); ip != nil {
			return net.JoinHostPort(ip.String(), port), true
		}
		// 域名:port
		host = strings.TrimSuffix(host, ".")
		return host + ":" + port, true
	}
	return "", false
}

// endpointKey 从目标地址（host:port / [ipv6]:port）提取归一化 "host:port" key。
func endpointKey(addr string) (string, bool) {
	return parseHostPortToken(addr)
}

// normalizeAclHost 从地址中提取主机/IP 并归一化（去掉端口、保留 IPv6 无括号、转小写）。
func normalizeAclHost(addr string) string {
	host := addr
	if strings.HasPrefix(host, "[") {
		// [ipv6]:port 或 [ipv6]
		if i := strings.Index(host, "]"); i > 0 {
			host = host[1:i]
		} else {
			return ""
		}
	} else if strings.Count(host, ":") == 1 {
		// host:port（ipv4 或域名）
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	} else if strings.Count(host, ":") > 1 {
		// 裸 IPv6
		if net.ParseIP(host) == nil {
			return ""
		}
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	host = strings.TrimSuffix(host, ".")
	host = strings.ToLower(host)
	return host
}
