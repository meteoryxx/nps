package common

import "testing"

func TestProxyACL(t *testing.T) {
	raw := `
# 注释行
10.0.0.0/8
192.168.1.1
example.com
*.google.com
*nps.org
`
	acl := ParseProxyACL(raw)
	if !acl.Enabled() {
		t.Fatal("acl should be enabled")
	}
	cases := []struct {
		addr string
		want bool
	}{
		{"10.1.2.3:443", true},
		{"10.1.2.3", true},
		{"192.168.1.1:80", true},
		{"192.168.1.2:80", false},
		{"example.com:8080", true},
		{"EXAMPLE.com", true},
		{"sub.example.com", false}, // 精确域名不含子域名
		{"mail.google.com:443", true},
		{"google.com", false},      // *.google.com 不含根域名
		{"nps.org", true},          // *nps.org 含根域名
		{"docs.nps.org", true},     // *nps.org 含子域名
		{"evil.com", false},
		{"[2001:db8::1]:443", false},
	}
	for _, c := range cases {
		if got := acl.Allows(c.addr); got != c.want {
			t.Errorf("Allows(%q) = %v, want %v", c.addr, got, c.want)
		}
	}

	// IPv6 与 CIDR
	acl6 := ParseProxyACL("2001:db8::/32\n2001:db8::1")
	if !acl6.Allows("[2001:db8::1]:443") || !acl6.Allows("[2001:db8:1::2]:80") {
		t.Error("ipv6 cidr match failed")
	}
	if acl6.Allows("[2001:db9::1]:443") {
		t.Error("ipv6 cidr should not match 2001:db9::/32")
	}

	// host:port 精确条目：仅匹配该 host+port；host 条目匹配任意端口
	aclPort := ParseProxyACL("127.0.0.1:18000\nexample.com:443")
	if !aclPort.Allows("127.0.0.1:18000") {
		t.Error("exact endpoint should match")
	}
	if aclPort.Allows("127.0.0.1:8090") {
		t.Error("exact endpoint should not match other port")
	}
	if !aclPort.Allows("example.com:443") || aclPort.Allows("example.com:80") {
		t.Error("domain:port exact match failed")
	}

	// 空列表始终不允许（Enabled=false 时由调用方决定放行语义）
	empty := ParseProxyACL("")
	if empty.Enabled() {
		t.Error("empty acl should be disabled")
	}
}
