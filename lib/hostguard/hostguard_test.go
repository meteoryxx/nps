package hostguard

import (
	"net/http"
	"testing"
	"time"
)

func TestEvaluateIPACL(t *testing.T) {
	now := time.Now()
	r := HostRules{HostId: 101, IPACLMode: IPACLWhite, IPACL: "10.0.0.0/8\n192.168.1.5"}
	if d := EvaluateRequest(r, "10.1.2.3", "", "", now); !d.Allow {
		t.Fatalf("whitelist should allow 10.1.2.3, got %+v", d)
	}
	if d := EvaluateRequest(r, "192.168.1.5", "", "", now); !d.Allow {
		t.Fatalf("whitelist should allow exact ip, got %+v", d)
	}
	if d := EvaluateRequest(r, "8.8.8.8", "", "", now); d.Allow || d.Status != 403 {
		t.Fatalf("whitelist should reject 8.8.8.8, got %+v", d)
	}

	r = HostRules{HostId: 102, IPACLMode: IPACLBlack, IPACL: "10.0.0.0/8\n1.2.3.4"}
	if d := EvaluateRequest(r, "10.9.9.9", "", "", now); d.Allow || d.Status != 403 {
		t.Fatalf("blacklist should reject 10.9.9.9, got %+v", d)
	}
	if d := EvaluateRequest(r, "1.2.3.4", "", "", now); d.Allow {
		t.Fatalf("blacklist should reject 1.2.3.4, got %+v", d)
	}
	if d := EvaluateRequest(r, "8.8.8.8", "", "", now); !d.Allow {
		t.Fatalf("blacklist should allow 8.8.8.8, got %+v", d)
	}

	// 模式 0 或空列表不限制
	r = HostRules{HostId: 103, IPACLMode: IPACLOff, IPACL: "1.2.3.4"}
	if d := EvaluateRequest(r, "1.2.3.4", "", "", now); !d.Allow {
		t.Fatalf("IPACL off should allow all, got %+v", d)
	}
	r = HostRules{HostId: 104, IPACLMode: IPACLWhite, IPACL: "  \n# only comment\n"}
	if d := EvaluateRequest(r, "8.8.8.8", "", "", now); !d.Allow {
		t.Fatalf("empty ACL list should not block, got %+v", d)
	}
}

func TestEvaluateDenyUA(t *testing.T) {
	now := time.Now()
	r := HostRules{HostId: 110, DenyUA: "# comment\ncurl\nBadBot/[0-9]+"}
	if d := EvaluateRequest(r, "1.1.1.1", "curl/8.0", "", now); d.Allow || d.Status != 403 {
		t.Fatalf("curl should be denied, got %+v", d)
	}
	if d := EvaluateRequest(r, "1.1.1.1", "BadBot/12 x", "", now); d.Allow || d.Status != 403 {
		t.Fatalf("regex deny should work, got %+v", d)
	}
	if d := EvaluateRequest(r, "1.1.1.1", "Mozilla/5.0", "", now); !d.Allow {
		t.Fatalf("normal UA should pass, got %+v", d)
	}
}

func TestEvaluateReferer(t *testing.T) {
	now := time.Now()
	r := HostRules{
		HostId:           120,
		RefererWhitelist: "example.com\n*.trusted.cn\nhttps://cdn.site.org/path\nre:^https://app\\.ok\\.com/",
	}
	cases := []struct {
		ref  string
		want bool
	}{
		{"https://example.com/page", true},
		{"https://a.trusted.cn/x", true},
		{"https://cdn.site.org/path/x", true},
		{"https://app.ok.com/home", true},
		{"https://evil.com/x", false},
		{"", true}, // 未开 RefererCheckEmpty 时空 Referer 放行
	}
	for _, c := range cases {
		if d := EvaluateRequest(r, "1.1.1.1", "Mozilla", c.ref, now); d.Allow != c.want {
			t.Fatalf("referer %q allow=%v want %v (%+v)", c.ref, d.Allow, c.want, d)
		}
	}

	r2 := HostRules{HostId: 121, RefererWhitelist: "example.com", RefererCheckEmpty: true}
	if d := EvaluateRequest(r2, "1.1.1.1", "Mozilla", "", now); d.Allow || d.Status != 403 {
		t.Fatalf("empty referer should be denied, got %+v", d)
	}
	if d := EvaluateRequest(r2, "1.1.1.1", "Mozilla", "https://example.com/a", now); !d.Allow {
		t.Fatalf("whitelisted referer should pass, got %+v", d)
	}

	// 只开 RefererCheckEmpty、无白名单：有 Referer 放行
	r3 := HostRules{HostId: 122, RefererCheckEmpty: true}
	if d := EvaluateRequest(r3, "1.1.1.1", "Mozilla", "https://anything.com/", now); !d.Allow {
		t.Fatalf("non-empty referer should pass without whitelist, got %+v", d)
	}
	if d := EvaluateRequest(r3, "1.1.1.1", "Mozilla", "", now); d.Allow {
		t.Fatalf("empty referer should be denied when check empty on, got %+v", d)
	}
}

func TestEvaluateRateLimit(t *testing.T) {
	ResetLimiter()
	now := time.Unix(1700000000, 0)
	r := HostRules{HostId: 130, RateLimitQPS: 2}
	if d := EvaluateRequest(r, "9.9.9.9", "Mozilla", "", now); !d.Allow {
		t.Fatalf("1st request should pass: %+v", d)
	}
	if d := EvaluateRequest(r, "9.9.9.9", "Mozilla", "", now); !d.Allow {
		t.Fatalf("2nd request should pass: %+v", d)
	}
	if d := EvaluateRequest(r, "9.9.9.9", "Mozilla", "", now); d.Allow || d.Status != 429 {
		t.Fatalf("3rd request should be 429, got %+v", d)
	}
	// 不同 IP 独立计数
	if d := EvaluateRequest(r, "9.9.9.10", "Mozilla", "", now); !d.Allow {
		t.Fatalf("other ip should pass: %+v", d)
	}
	// 下一秒窗口重置
	if d := EvaluateRequest(r, "9.9.9.9", "Mozilla", "", now.Add(time.Second)); !d.Allow {
		t.Fatalf("next second should pass: %+v", d)
	}
	// 不同主机独立计数
	r2 := HostRules{HostId: 131, RateLimitQPS: 1}
	if d := EvaluateRequest(r2, "9.9.9.9", "Mozilla", "", now); !d.Allow {
		t.Fatalf("other host should pass: %+v", d)
	}
	ResetLimiter()
}

func TestSecurityHeaders(t *testing.T) {
	if len(SecurityHeaderPresets) == 0 {
		t.Fatal("expected presets")
	}
	raw := "# comment\nX-Frame-Options: DENY\nX-Test: 1\nInvalidLine\n: empty\nContent-Security-Policy: default-src 'self'\n"
	hs := ParseHeaders(raw)
	if len(hs) != 3 {
		t.Fatalf("expected 3 headers, got %v", hs)
	}
	h := http.Header{}
	ApplyResponseHeaders(h.Set, raw)
	if h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("X-Frame-Options not applied: %v", h)
	}
	if h.Get("Content-Security-Policy") != "default-src 'self'" {
		t.Fatalf("CSP not applied: %v", h)
	}
	if len(ParseHeaders(SecurityHeaderPresets["strict"])) < 4 {
		t.Fatalf("strict preset should contain headers")
	}
	if len(ParseHeaders(SecurityHeaderPresets["basic"])) != 3 {
		t.Fatalf("basic preset should contain 3 headers")
	}
}
