package proxyauth

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"ehang.io/nps/lib/common"
)

// reservedCIDRs 是除标准私网/回环/链路本地之外，默认同样拒绝的保留段。
var reservedCIDRs = func() []*net.IPNet {
	raw := []string{
		"100.64.0.0/10", // CGNAT
		"192.0.0.0/24",  // IETF 协议保留
		"198.18.0.0/15", // 基准测试
		"240.0.0.0/4",   // 保留 + 广播
	}
	out := make([]*net.IPNet, 0, len(raw))
	for _, r := range raw {
		if _, n, err := net.ParseCIDR(r); err == nil && n != nil {
			out = append(out, n)
		}
	}
	return out
}()

// SourceIP 从 "ip:port" / "[ipv6]:port" / 裸 IP 中提取 IP 字符串。
func SourceIP(remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

// AllowSourceIP 判断来源地址是否命中白名单；白名单为空表示不限制。
// 白名单每行一个条目，支持 IP、CIDR，注释行以 # 或 ; 开头。
func AllowSourceIP(whitelist, remoteAddr string) bool {
	if strings.TrimSpace(whitelist) == "" {
		return true
	}
	acl := common.ParseProxyACL(whitelist)
	if !acl.Enabled() {
		return true
	}
	ip := SourceIP(remoteAddr)
	if ip == "" {
		return false
	}
	return acl.Allows(ip)
}

// DestPolicy 是服务端出网代理的目标防滥用策略：
// 默认拒绝内网/回环/链路本地/保留地址与 nps 自身端口，避免代理被用于内网穿透与自攻。
type DestPolicy struct {
	allowPrivate bool
	deniedPorts  map[int]bool
}

// NewDestPolicy 构造目标策略。allowPrivate 为 true 时放开内网/回环地址；
// deniedPorts 中的端口（nps 自身监听端口）始终拒绝。
func NewDestPolicy(allowPrivate bool, deniedPorts []int) *DestPolicy {
	set := make(map[int]bool, len(deniedPorts))
	for _, p := range deniedPorts {
		if p > 0 {
			set[p] = true
		}
	}
	return &DestPolicy{allowPrivate: allowPrivate, deniedPorts: set}
}

// Check 判断目标地址（host:port）是否允许访问。
// 域名不做 DNS 解析（避免 SSRF 绕过），仅拦截 localhost 及其子域。
func (p *DestPolicy) Check(addr string) error {
	if p == nil {
		return nil
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
		portStr = ""
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if portStr != "" {
		if port, err := strconv.Atoi(portStr); err == nil && p.deniedPorts[port] {
			return fmt.Errorf("%w: %s 命中 nps 自身端口 %d", ErrDestDenied, addr, port)
		}
	}
	if p.allowPrivate {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if isRestrictedIP(ip) {
			return fmt.Errorf("%w: %s 属于内网/保留地址", ErrDestDenied, addr)
		}
		return nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return fmt.Errorf("%w: %s 指向本机", ErrDestDenied, addr)
	}
	return nil
}

// ResolveAndCheck 校验目标地址并返回实际拨号地址。
// 域名会先解析成 IP 再按内网/保留地址规则校验，并返回解析出的 IP:port，
// 使「校验」与「拨号」使用同一个地址，避免用指向内网的域名或 DNS 重绑定绕过；
// lookup 为域名解析函数，传 nil 时使用 net.LookupIP。
func (p *DestPolicy) ResolveAndCheck(addr string, lookup func(string) ([]net.IP, error)) (string, error) {
	if p == nil {
		return addr, nil
	}
	if err := p.Check(addr); err != nil {
		return "", err
	}
	if p.allowPrivate {
		// 放开内网时不解析，保持原样拨号
		return addr, nil
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || portStr == "" {
		return addr, nil
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) != nil {
		// IP 字面量不需要解析
		return addr, nil
	}
	if lookup == nil {
		lookup = net.LookupIP
	}
	ips, err := lookup(host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("%w: %s 域名解析失败", ErrDestDenied, addr)
	}
	for _, ip := range ips {
		if ip != nil && isRestrictedIP(ip) {
			return "", fmt.Errorf("%w: %s 解析到内网/保留地址 %s", ErrDestDenied, addr, ip.String())
		}
	}
	dial := ips[0]
	for _, ip := range ips {
		if ip != nil && ip.To4() != nil {
			dial = ip
			break
		}
	}
	return net.JoinHostPort(dial.String(), portStr), nil
}

func isRestrictedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, n := range reservedCIDRs {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}
