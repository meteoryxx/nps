package apitoken

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withClock(t *testing.T, unix int64) {
	t.Helper()
	old := nowUnix
	nowUnix = func() int64 { return unix }
	t.Cleanup(func() { nowUnix = old })
}

func TestTokenCreateVerifyDelete(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	if _, _, err := m.Create(Options{Name: "   "}); err == nil {
		t.Fatal("empty name should fail")
	}
	if _, _, err := m.Create(Options{Name: strings.Repeat("a", 65)}); err == nil {
		t.Fatal("too long name should fail")
	}

	v, plain, err := m.Create(Options{Name: "ci-bot"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !strings.HasPrefix(plain, "nps_") || len(plain) != 4+64 {
		t.Fatalf("unexpected plain format: %q", plain)
	}
	if v.Name != "ci-bot" || v.Prefix == "" || strings.Contains(plain, v.Prefix[:3]) == false {
		t.Fatalf("unexpected view: %+v", v)
	}
	if v.Scope != ScopeReadWrite || !v.CanWrite() || v.IsReadOnly() {
		t.Fatalf("default scope must be readwrite: %+v", v)
	}
	if v.ExpireAt != 0 || v.IPWhitelist != "" || v.Expired {
		t.Fatalf("default token must never expire and allow any ip: %+v", v)
	}
	if !m.Verify(plain, "1.2.3.4") {
		t.Fatal("verify should succeed")
	}
	if m.Verify(plain+"x", "1.2.3.4") || m.Verify("", "1.2.3.4") || m.Verify("nps_bad", "1.2.3.4") {
		t.Fatal("verify should reject invalid tokens")
	}
	list := m.List()
	if len(list) != 1 || list[0].LastUsedAt == 0 || list[0].LastIP != "1.2.3.4" {
		t.Fatalf("unexpected list: %+v", list)
	}

	// 落盘文件不应包含明文
	b, err := os.ReadFile(filepath.Join(dir, "conf", "api_tokens.json"))
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if strings.Contains(string(b), plain) {
		t.Fatal("store must not contain plaintext token")
	}
	// JSON 展示结构不应包含 hash 字段
	jb, _ := json.Marshal(list)
	if strings.Contains(string(jb), "hash") || strings.Contains(string(jb), plain) {
		t.Fatalf("view json leaks sensitive data: %s", jb)
	}
	if !strings.HasPrefix(plain, strings.TrimSuffix(v.Prefix, "…")) {
		t.Fatalf("prefix %q should be a prefix of the plain token", v.Prefix)
	}

	// 重新加载后仍可校验
	m2 := NewManager(dir)
	if !m2.Verify(plain, "5.6.7.8") {
		t.Fatal("verify after reload should succeed")
	}
	if err := m.Delete(v.Id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if m.Verify(plain, "5.6.7.8") {
		t.Fatal("deleted token should not verify")
	}
	if err := m.Delete(9999); err == nil {
		t.Fatal("deleting missing token should fail")
	}
	if len(m.List()) != 0 {
		t.Fatalf("expected empty list after delete, got %+v", m.List())
	}
}

func TestTokenScope(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	if _, _, err := m.Create(Options{Name: "bad", Scope: "bogus"}); err == nil {
		t.Fatal("invalid scope must be rejected")
	}

	v, plain, err := m.Create(Options{Name: "ro", Scope: " READONLY "})
	if err != nil {
		t.Fatalf("create readonly: %v", err)
	}
	if v.Scope != ScopeReadOnly || v.CanWrite() || !v.IsReadOnly() {
		t.Fatalf("unexpected readonly view: %+v", v)
	}
	got, err := m.VerifyView(plain, "1.2.3.4")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Scope != ScopeReadOnly || got.CanWrite() {
		t.Fatalf("verify view must keep the scope: %+v", got)
	}

	v2, _, err := m.Create(Options{Name: "rw", Scope: ScopeReadWrite})
	if err != nil {
		t.Fatalf("create readwrite: %v", err)
	}
	if v2.Scope != ScopeReadWrite || !v2.CanWrite() || v2.IsReadOnly() {
		t.Fatalf("unexpected readwrite view: %+v", v2)
	}

	// 权限要落盘
	m2 := NewManager(dir)
	views := m2.List()
	if len(views) != 2 {
		t.Fatalf("expect 2 tokens after reload, got %d", len(views))
	}
	for _, view := range views {
		if view.Name == "ro" && view.Scope != ScopeReadOnly {
			t.Fatalf("readonly scope must persist: %+v", view)
		}
		if view.Name == "rw" && view.Scope != ScopeReadWrite {
			t.Fatalf("readwrite scope must persist: %+v", view)
		}
	}
}

func TestTokenExpiry(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	base := int64(1790000000)
	withClock(t, base)

	if _, _, err := m.Create(Options{Name: "past", ExpireAt: base - 1}); err == nil {
		t.Fatal("expire_at in the past must be rejected")
	}
	v, plain, err := m.Create(Options{Name: "soon", ExpireAt: base + 60})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if v.ExpireAt != base+60 || v.Expired {
		t.Fatalf("unexpected view: %+v", v)
	}
	if _, err := m.VerifyView(plain, "1.2.3.4"); err != nil {
		t.Fatalf("token must be valid before expiry: %v", err)
	}

	nowUnix = func() int64 { return base + 61 }
	if _, err := m.VerifyView(plain, "1.2.3.4"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("want ErrTokenExpired, got %v", err)
	}
	if m.Verify(plain, "1.2.3.4") {
		t.Fatal("expired token must not verify")
	}
	views := m.List()
	if len(views) != 1 || !views[0].Expired {
		t.Fatalf("list must flag the expired token: %+v", views)
	}
	if NewManager(dir).Verify(plain, "1.2.3.4") {
		t.Fatal("expired token must not verify after reload")
	}

	// 延长有效期后可继续使用
	exp := base + 3600
	if _, err := m.Update(v.Id, UpdateOptions{ExpireAt: &exp}); err != nil {
		t.Fatalf("update: %v", err)
	}
	if !m.Verify(plain, "1.2.3.4") {
		t.Fatal("extended token must verify")
	}
	// 清除有效期
	var zero int64
	view, err := m.Update(v.Id, UpdateOptions{ExpireAt: &zero})
	if err != nil || view.ExpireAt != 0 || view.Expired {
		t.Fatalf("clear expiry: %+v %v", view, err)
	}
}

func TestTokenIPWhitelist(t *testing.T) {
	m := NewManager(t.TempDir())
	if _, _, err := m.Create(Options{Name: "bad-cidr", IPWhitelist: "1.2.3.4/33"}); err == nil {
		t.Fatal("invalid cidr must be rejected")
	}
	if _, _, err := m.Create(Options{Name: "bad-domain", IPWhitelist: "example.com"}); err == nil {
		t.Fatal("domain entry must be rejected")
	}

	v, plain, err := m.Create(Options{Name: "office", IPWhitelist: "10.0.0.0/8\n# 办公网\n192.168.1.5\n2001:db8::1"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !strings.Contains(v.IPWhitelist, "10.0.0.0/8") || strings.Contains(v.IPWhitelist, "办公网") {
		t.Fatalf("whitelist must be normalized: %q", v.IPWhitelist)
	}
	for _, remote := range []string{"10.1.2.3:5000", "192.168.1.5:80", "[2001:db8::1]:443", "10.0.0.9"} {
		if _, err := m.VerifyView(plain, remote); err != nil {
			t.Fatalf("whitelisted source %s must pass: %v", remote, err)
		}
	}
	if _, err := m.VerifyView(plain, "8.8.8.8:1234"); !errors.Is(err, ErrTokenIPDenied) {
		t.Fatalf("want ErrTokenIPDenied, got %v", err)
	}
	if m.Verify(plain, "8.8.8.8") {
		t.Fatal("source outside the whitelist must not verify")
	}

	_, plain2, err := m.Create(Options{Name: "any"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !m.Verify(plain2, "8.8.8.8") {
		t.Fatal("empty whitelist must allow any source")
	}
}

func TestTokenUpdate(t *testing.T) {
	m := NewManager(t.TempDir())
	v, plain, err := m.Create(Options{Name: "n1", Scope: ScopeReadOnly})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if _, err := m.Update(999, UpdateOptions{}); err == nil {
		t.Fatal("unknown id must fail")
	}
	empty := ""
	if _, err := m.Update(v.Id, UpdateOptions{Name: &empty}); err == nil {
		t.Fatal("empty name must fail")
	}
	bogus := "bogus"
	if _, err := m.Update(v.Id, UpdateOptions{Scope: &bogus}); err == nil {
		t.Fatal("invalid scope must fail")
	}
	if view, err := m.Update(v.Id, UpdateOptions{}); err != nil || view.Scope != ScopeReadOnly || view.Name != "n1" {
		t.Fatalf("no-op update must keep the token: %+v %v", view, err)
	}

	rw := ScopeReadWrite
	view, err := m.Update(v.Id, UpdateOptions{Scope: &rw})
	if err != nil || view.Scope != ScopeReadWrite || !view.CanWrite() {
		t.Fatalf("scope upgrade failed: %+v %v", view, err)
	}

	name := "n2"
	wl := "10.0.0.0/8"
	view, err = m.Update(v.Id, UpdateOptions{Name: &name, IPWhitelist: &wl})
	if err != nil || view.Name != "n2" || view.IPWhitelist != "10.0.0.0/8" {
		t.Fatalf("name/whitelist update failed: %+v %v", view, err)
	}
	if _, err := m.VerifyView(plain, "8.8.8.8"); !errors.Is(err, ErrTokenIPDenied) {
		t.Fatalf("want ErrTokenIPDenied, got %v", err)
	}

	clear := ""
	if view, err = m.Update(v.Id, UpdateOptions{IPWhitelist: &clear}); err != nil || view.IPWhitelist != "" {
		t.Fatalf("clear whitelist failed: %+v %v", view, err)
	}
	if !m.Verify(plain, "8.8.8.8") {
		t.Fatal("cleared whitelist must allow any source")
	}

	badWL := "not-an-ip"
	if _, err := m.Update(v.Id, UpdateOptions{IPWhitelist: &badWL}); err == nil {
		t.Fatal("invalid whitelist entry must be rejected")
	}
}

func TestLoadLegacyTokensWithoutScope(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// 旧格式：没有 scope / expire_at / ip_whitelist，且 next_id 丢失、ID 与下标不对应
	legacy := `{"tokens":[{"id":5,"name":"old-a","prefix":"nps_aaa","hash":"` + hashToken("nps_plain-a") + `","created_at":1},
{"id":9,"name":"old-b","prefix":"nps_bbb","hash":"` + hashToken("nps_plain-b") + `","created_at":2}]}`
	if err := os.WriteFile(filepath.Join(confDir, "api_tokens.json"), []byte(legacy), 0600); err != nil {
		t.Fatalf("write store: %v", err)
	}
	m := NewManager(dir)
	views := m.List()
	if len(views) != 2 {
		t.Fatalf("expect 2 legacy tokens, got %d", len(views))
	}
	for _, v := range views {
		if v.Scope != ScopeReadWrite || !v.CanWrite() || v.Expired || v.ExpireAt != 0 || v.IPWhitelist != "" {
			t.Fatalf("legacy token must default to readwrite without limits: %+v", v)
		}
	}
	if !m.Verify("nps_plain-a", "1.2.3.4") || !m.Verify("nps_plain-b", "8.8.8.8") {
		t.Fatal("legacy tokens must still verify")
	}
	// 新建 Token 的 ID 不能与已有 ID 冲突
	v, _, err := m.Create(Options{Name: "new"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if v.Id <= 9 {
		t.Fatalf("new id must be greater than existing ids, got %d", v.Id)
	}
}

func TestVerifyViewInvalidToken(t *testing.T) {
	m := NewManager(t.TempDir())
	for _, plain := range []string{"", "nps_nope", "nps_" + strings.Repeat("0", 64)} {
		if _, err := m.VerifyView(plain, "1.2.3.4"); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("want ErrTokenInvalid for %q, got %v", plain, err)
		}
	}
}
