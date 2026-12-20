package proxyauth

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestManager(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	return NewManager(dir), dir
}

func mustSave(t *testing.T, m *Manager, in Input) View {
	t.Helper()
	v, err := m.Save(in)
	if err != nil {
		t.Fatalf("save %s: %v", in.Username, err)
	}
	return v
}

func TestSaveAuthAndNoPlaintext(t *testing.T) {
	m, dir := newTestManager(t)
	v := mustSave(t, m, Input{TunnelId: 7, Username: "alice", Password: "s3cret", Enabled: true, MaxConn: 2, QPS: 5, FlowLimit: 1024})
	if v.Id == 0 {
		t.Fatal("expect non-zero id")
	}
	if _, err := m.Auth(7, "alice", "s3cret"); err != nil {
		t.Fatalf("auth ok case: %v", err)
	}
	if _, err := m.Auth(7, "alice", "bad"); !errors.Is(err, ErrBadCredential) {
		t.Fatalf("want ErrBadCredential, got %v", err)
	}
	if _, err := m.Auth(7, "bob", "s3cret"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("want ErrNoAccount for unknown user, got %v", err)
	}
	if _, err := m.Auth(8, "alice", "s3cret"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("want ErrNoAccount for other tunnel, got %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "conf", "proxy_accounts.json"))
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	if strings.Contains(string(b), "s3cret") {
		t.Fatal("plaintext password must not be persisted")
	}
}

func TestSaveUpdateKeepsPassword(t *testing.T) {
	m, _ := newTestManager(t)
	v := mustSave(t, m, Input{TunnelId: 1, Username: "u", Password: "keepme", Enabled: true})
	if _, err := m.Save(Input{Id: v.Id, TunnelId: 1, Username: "u", Enabled: true, MaxConn: 9}); err != nil {
		t.Fatalf("update: %v", err)
	}
	if _, err := m.Auth(1, "u", "keepme"); err != nil {
		t.Fatalf("password should be kept on empty update: %v", err)
	}
	views := m.ListByTunnel(1)
	if len(views) != 1 || views[0].MaxConn != 9 {
		t.Fatalf("update not applied: %+v", views)
	}
	if _, err := m.Save(Input{Id: v.Id, TunnelId: 1, Username: "u", Password: "newpwd", Enabled: true}); err != nil {
		t.Fatalf("update password: %v", err)
	}
	if _, err := m.Auth(1, "u", "newpwd"); err != nil {
		t.Fatalf("new password should work: %v", err)
	}
	if _, err := m.Auth(1, "u", "keepme"); !errors.Is(err, ErrBadCredential) {
		t.Fatalf("old password must stop working, got %v", err)
	}
}

func TestDuplicateUsernamePerTunnel(t *testing.T) {
	m, _ := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 3, Username: "dup", Password: "p", Enabled: true})
	if _, err := m.Save(Input{TunnelId: 3, Username: "dup", Password: "p2", Enabled: true}); err == nil {
		t.Fatal("duplicate username on same tunnel must be rejected")
	}
	if _, err := m.Save(Input{TunnelId: 4, Username: "dup", Password: "p3", Enabled: true}); err != nil {
		t.Fatalf("same username on another tunnel must be allowed: %v", err)
	}
}

func TestSaveValidation(t *testing.T) {
	m, _ := newTestManager(t)
	if _, err := m.Save(Input{TunnelId: 1, Username: "", Password: "p", Enabled: true}); err == nil {
		t.Fatal("empty username must be rejected")
	}
	if _, err := m.Save(Input{TunnelId: 1, Username: "u", Password: "", Enabled: true}); err == nil {
		t.Fatal("new account without password must be rejected")
	}
	if _, err := m.Save(Input{TunnelId: 0, Username: "u", Password: "p", Enabled: true}); err == nil {
		t.Fatal("tunnel id 0 must be rejected")
	}
	if _, err := m.Save(Input{Id: 999, TunnelId: 1, Username: "u", Password: "p", Enabled: true}); err == nil {
		t.Fatal("unknown id must be rejected")
	}
}

func TestDisabledAndExpired(t *testing.T) {
	m, _ := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 1, Username: "off", Password: "p", Enabled: false})
	if _, err := m.Auth(1, "off", "p"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
	mustSave(t, m, Input{TunnelId: 1, Username: "old", Password: "p", Enabled: true, ExpireAt: time.Now().Add(-time.Minute).Unix()})
	if _, err := m.Auth(1, "old", "p"); !errors.Is(err, ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
	mustSave(t, m, Input{TunnelId: 1, Username: "future", Password: "p", Enabled: true, ExpireAt: time.Now().Add(time.Hour).Unix()})
	if _, err := m.Auth(1, "future", "p"); err != nil {
		t.Fatalf("future expire must pass: %v", err)
	}
}

func TestConnLimit(t *testing.T) {
	m, _ := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 1, Username: "u", Password: "p", Enabled: true, MaxConn: 1})
	s1, err := m.Acquire(1, "u")
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if _, err := m.Acquire(1, "u"); !errors.Is(err, ErrConnLimit) {
		t.Fatalf("want ErrConnLimit, got %v", err)
	}
	s1.Close()
	s2, err := m.Acquire(1, "u")
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	s2.Close()
	s2.Close() // 重复 Close 必须安全
}

func TestQPSLimit(t *testing.T) {
	m, _ := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 1, Username: "u", Password: "p", Enabled: true, MaxConn: 10, QPS: 2})
	for i := 0; i < 2; i++ {
		s, err := m.Acquire(1, "u")
		if err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		defer s.Close()
	}
	if _, err := m.Acquire(1, "u"); !errors.Is(err, ErrRateLimit) {
		t.Fatalf("want ErrRateLimit, got %v", err)
	}
}

func TestFlowQuota(t *testing.T) {
	m, _ := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 1, Username: "u", Password: "p", Enabled: true, FlowLimit: 100})
	s, err := m.Acquire(1, "u")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	s.AddFlow(60, 50)
	s.Close()
	if _, err := m.Acquire(1, "u"); !errors.Is(err, ErrFlowLimit) {
		t.Fatalf("want ErrFlowLimit, got %v", err)
	}
	views := m.ListByTunnel(1)
	if len(views) != 1 || views[0].FlowIn != 60 || views[0].FlowOut != 50 {
		t.Fatalf("flow not accounted: %+v", views)
	}
}

func TestPersistenceReload(t *testing.T) {
	dir := t.TempDir()
	m1 := NewManager(dir)
	mustSave(t, m1, Input{TunnelId: 2, Username: "u", Password: "p", Enabled: true, FlowLimit: 1000})
	s, err := m1.Acquire(2, "u")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	s.AddFlow(10, 20)
	s.Close()
	if err := m1.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	m2 := NewManager(dir)
	views := m2.ListByTunnel(2)
	if len(views) != 1 {
		t.Fatalf("expect 1 account after reload, got %d", len(views))
	}
	if views[0].FlowIn != 10 || views[0].FlowOut != 20 {
		t.Fatalf("flow counters not persisted: %+v", views[0])
	}
	if _, err := m2.Auth(2, "u", "p"); err != nil {
		t.Fatalf("auth after reload: %v", err)
	}
}

func TestDeleteAndDeleteByTunnel(t *testing.T) {
	m, _ := newTestManager(t)
	v1 := mustSave(t, m, Input{TunnelId: 5, Username: "a", Password: "p", Enabled: true})
	mustSave(t, m, Input{TunnelId: 5, Username: "b", Password: "p", Enabled: true})
	mustSave(t, m, Input{TunnelId: 6, Username: "c", Password: "p", Enabled: true})
	if err := m.Delete(v1.Id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := m.Delete(v1.Id); err == nil {
		t.Fatal("delete twice must fail")
	}
	if m.CountByTunnel(5) != 1 {
		t.Fatalf("expect 1 account left on tunnel 5, got %d", m.CountByTunnel(5))
	}
	if err := m.DeleteByTunnel(5); err != nil {
		t.Fatalf("delete by tunnel: %v", err)
	}
	if m.CountByTunnel(5) != 0 {
		t.Fatal("tunnel 5 accounts must be gone")
	}
	if m.CountByTunnel(6) != 1 {
		t.Fatal("other tunnel must be untouched")
	}
}

func TestTermRules(t *testing.T) {
	m, _ := newTestManager(t)
	now := time.Now().Unix()

	v := mustSave(t, m, Input{TunnelId: 1, Username: "long", Password: "p", Enabled: true, Term: TermLong})
	if v.Term != TermLong || v.ExpireAt != 0 || v.Expired {
		t.Fatalf("long term account must not expire: %+v", v)
	}
	if _, err := m.Save(Input{TunnelId: 1, Username: "long2", Password: "p", Enabled: true, Term: TermLong, ExpireAt: now + 3600}); err == nil {
		t.Fatal("long term account with expire_at must be rejected")
	}

	v = mustSave(t, m, Input{TunnelId: 1, Username: "short", Password: "p", Enabled: true, Term: TermShort, ExpireAt: now + 3600})
	if v.Term != TermShort || v.Expired {
		t.Fatalf("short term account must carry a future expiry: %+v", v)
	}
	if _, err := m.Save(Input{TunnelId: 1, Username: "short2", Password: "p", Enabled: true, Term: TermShort, ExpireAt: now - 60}); err == nil {
		t.Fatal("short term account with past expire_at must be rejected")
	}
	if _, err := m.Save(Input{TunnelId: 1, Username: "short3", Password: "p", Enabled: true, Term: TermShort}); err == nil {
		t.Fatal("short term account without expire_at must be rejected")
	}
	if _, err := m.Save(Input{TunnelId: 1, Username: "bad", Password: "p", Enabled: true, Term: "month"}); err == nil {
		t.Fatal("unknown term must be rejected")
	}
}

func TestTermLegacyCallersUnaffected(t *testing.T) {
	m, _ := newTestManager(t)
	now := time.Now().Unix()

	v := mustSave(t, m, Input{TunnelId: 1, Username: "a", Password: "p", Enabled: true})
	if v.Term != TermLong {
		t.Fatalf("empty term without expiry must infer long, got %q", v.Term)
	}
	v = mustSave(t, m, Input{TunnelId: 1, Username: "b", Password: "p", Enabled: true, ExpireAt: now - 10})
	if v.Term != TermShort || !v.Expired {
		t.Fatalf("empty term with past expiry must infer short, got %+v", v)
	}
}

func TestTermPersistedAndInferredOnLoad(t *testing.T) {
	dir := t.TempDir()
	m1 := NewManager(dir)
	mustSave(t, m1, Input{TunnelId: 1, Username: "long", Password: "p", Enabled: true, Term: TermLong})
	mustSave(t, m1, Input{TunnelId: 1, Username: "short", Password: "p", Enabled: true, Term: TermShort, ExpireAt: time.Now().Add(time.Hour).Unix()})

	m2 := NewManager(dir)
	for _, v := range m2.ListByTunnel(1) {
		if v.Username == "long" && v.Term != TermLong {
			t.Fatalf("long term must survive reload: %+v", v)
		}
		if v.Username == "short" && v.Term != TermShort {
			t.Fatalf("short term must survive reload: %+v", v)
		}
	}

	legacy := `{"next_id":9,"accounts":[{"id":8,"tunnel_id":1,"username":"old","salt":"s","password_hash":"h","enabled":true,"expire_at":0}]}`
	if err := os.WriteFile(filepath.Join(dir, "conf", "proxy_accounts.json"), []byte(legacy), 0600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}
	m3 := NewManager(dir)
	views := m3.ListByTunnel(1)
	if len(views) != 1 || views[0].Term != TermLong {
		t.Fatalf("legacy account must be inferred as long term: %+v", views)
	}
}

func TestSetEnabledAndGet(t *testing.T) {
	m, _ := newTestManager(t)
	v := mustSave(t, m, Input{TunnelId: 1, Username: "u", Password: "p", Enabled: true, Term: TermShort, ExpireAt: time.Now().Add(time.Hour).Unix()})

	got, err := m.Get(v.Id)
	if err != nil || got.Username != "u" {
		t.Fatalf("get: %+v %v", got, err)
	}
	if _, err := m.Get(9999); err == nil {
		t.Fatal("unknown id must fail")
	}
	off, err := m.SetEnabled(v.Id, false)
	if err != nil || off.Enabled {
		t.Fatalf("disable: %+v %v", off, err)
	}
	if _, err := m.Auth(1, "u", "p"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled account must not authenticate, got %v", err)
	}
	on, err := m.SetEnabled(v.Id, true)
	if err != nil || !on.Enabled {
		t.Fatalf("enable: %+v %v", on, err)
	}
	if _, err := m.SetEnabled(9999, true); err == nil {
		t.Fatal("unknown id must fail")
	}
}

func TestExpiredShortAccountCanStillBeDisabledAndDeleted(t *testing.T) {
	m, _ := newTestManager(t)
	v := mustSave(t, m, Input{TunnelId: 1, Username: "u", Password: "p", Enabled: true, ExpireAt: time.Now().Add(-time.Minute).Unix()})
	if _, err := m.Save(Input{Id: v.Id, TunnelId: 1, Username: "u", Enabled: true, Remark: "x", Term: TermShort, ExpireAt: v.ExpireAt}); err == nil {
		t.Fatal("short term account with past expiry must be rejected on save")
	}
	if _, err := m.SetEnabled(v.Id, false); err != nil {
		t.Fatalf("toggle must work on expired account: %v", err)
	}
	if err := m.Delete(v.Id); err != nil {
		t.Fatalf("delete must work on expired account: %v", err)
	}
}

func TestAllowSourceIP(t *testing.T) {
	cases := []struct {
		whitelist string
		remote    string
		want      bool
	}{
		{"", "1.2.3.4:5678", true},
		{"1.2.3.4", "1.2.3.4:5678", true},
		{"1.2.3.4", "1.2.3.5:5678", false},
		{"10.0.0.0/8", "10.1.2.3:80", true},
		{"10.0.0.0/8\n1.2.3.4", "8.8.8.8:80", false},
		{"10.0.0.0/8\n1.2.3.4", "1.2.3.4:80", true},
		{"# comment\n192.168.1.0/24", "192.168.1.9:22", true},
	}
	for _, c := range cases {
		if got := AllowSourceIP(c.whitelist, c.remote); got != c.want {
			t.Fatalf("AllowSourceIP(%q, %q) = %v, want %v", c.whitelist, c.remote, got, c.want)
		}
	}
}

func TestDestPolicy(t *testing.T) {
	p := NewDestPolicy(false, []int{19080, 19012})
	denied := []string{
		"127.0.0.1:80", "10.0.0.5:443", "192.168.1.10:22", "172.16.0.1:80",
		"169.254.1.1:80", "[::1]:80", "localhost:8080", "LOCALHOST:80",
		"8.8.8.8:19080", "example.com:19012", "0.0.0.0:80", "224.0.0.1:80",
	}
	for _, a := range denied {
		if err := p.Check(a); err == nil {
			t.Fatalf("expect %s to be denied", a)
		}
	}
	allowed := []string{"8.8.8.8:443", "example.com:443", "1.1.1.1:53", "[2001:4860:4860::8888]:443"}
	for _, a := range allowed {
		if err := p.Check(a); err != nil {
			t.Fatalf("expect %s to be allowed, got %v", a, err)
		}
	}

	p2 := NewDestPolicy(true, []int{19080})
	if err := p2.Check("127.0.0.1:80"); err != nil {
		t.Fatalf("allowPrivate should permit loopback: %v", err)
	}
	if err := p2.Check("8.8.8.8:19080"); err == nil {
		t.Fatal("own ports must stay denied even with allowPrivate")
	}
}

func TestSessionWrapMetersAndReleases(t *testing.T) {
	m, _ := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 1, Username: "u", Password: "p", Enabled: true, MaxConn: 1})
	s, err := m.Acquire(1, "u")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	a, b := net.Pipe()
	w := s.Wrap(a)
	done := make(chan struct{})
	go func() {
		_, _ = w.Write([]byte("hello"))
		close(done)
	}()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(b, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	// net.Pipe 的 Write 在数据被读走后才返回，计量在返回之后落地，这里等它完成。
	<-done
	_ = w.Close()
	_ = b.Close()

	views := m.ListByTunnel(1)
	if len(views) != 1 {
		t.Fatalf("expect 1 account, got %d", len(views))
	}
	if views[0].FlowIn+views[0].FlowOut < 5 {
		t.Fatalf("bytes not metered: %+v", views[0])
	}
	if views[0].NowConn != 0 {
		t.Fatalf("conn slot not released: %d", views[0].NowConn)
	}
	if views[0].TotalConn != 1 {
		t.Fatalf("total conn should be 1, got %d", views[0].TotalConn)
	}
}

func TestTargetsSnapshot(t *testing.T) {
	m, _ := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 1, Username: "u", Password: "p", Enabled: true})
	s, err := m.Acquire(1, "u")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	s.RecordTarget("example.com:443")
	s.RecordTarget("example.com:443")
	s.RecordTarget("8.8.8.8:53")
	s.Close()

	ts := m.Targets(1, 10)
	if len(ts) != 2 {
		t.Fatalf("expect 2 targets, got %d", len(ts))
	}
	if ts[0].Addr != "example.com:443" || ts[0].Conns != 2 {
		t.Fatalf("unexpected top target: %+v", ts[0])
	}
	if m.Targets(2, 10) != nil && len(m.Targets(2, 10)) != 0 {
		t.Fatal("other tunnel must have no targets")
	}
}

func TestDestPolicyResolveAndCheck(t *testing.T) {
	p := NewDestPolicy(false, []int{19080})

	// 域名解析到回环 → 拒绝（防止用指向内网的域名绕过）
	loopback := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil }
	if _, err := p.ResolveAndCheck("evil.example.com:80", loopback); !errors.Is(err, ErrDestDenied) {
		t.Fatalf("domain resolving to loopback must be denied, got %v", err)
	}

	// 任一解析结果命中内网即拒绝
	mixed := func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("10.0.0.9")}, nil
	}
	if _, err := p.ResolveAndCheck("mixed.example.com:80", mixed); !errors.Is(err, ErrDestDenied) {
		t.Fatalf("any private answer must be denied, got %v", err)
	}

	// 公网域名 → 允许，并返回解析出的地址（校验与拨号用同一个地址，防 DNS 重绑定）
	public := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("93.184.216.34")}, nil }
	got, err := p.ResolveAndCheck("good.example.com:443", public)
	if err != nil {
		t.Fatalf("public domain must be allowed: %v", err)
	}
	if got != "93.184.216.34:443" {
		t.Fatalf("dial address must be the resolved ip, got %q", got)
	}

	// 双栈时优先 IPv4
	dual := func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("2001:4860:4860::8888"), net.ParseIP("93.184.216.34")}, nil
	}
	if got, err = p.ResolveAndCheck("dual.example.com:443", dual); err != nil || got != "93.184.216.34:443" {
		t.Fatalf("ipv4 must be preferred, got %q %v", got, err)
	}

	// 解析失败 → 拒绝（fail closed）
	nx := func(string) ([]net.IP, error) { return nil, errors.New("nxdomain") }
	if _, err := p.ResolveAndCheck("nx.example.com:80", nx); !errors.Is(err, ErrDestDenied) {
		t.Fatalf("unresolvable domain must be denied, got %v", err)
	}
	empty := func(string) ([]net.IP, error) { return nil, nil }
	if _, err := p.ResolveAndCheck("empty.example.com:80", empty); !errors.Is(err, ErrDestDenied) {
		t.Fatalf("empty dns answer must be denied, got %v", err)
	}

	// IP 字面量不触发解析
	called := false
	spy := func(string) ([]net.IP, error) { called = true; return nil, nil }
	if got, err = p.ResolveAndCheck("8.8.8.8:53", spy); err != nil || got != "8.8.8.8:53" {
		t.Fatalf("public ip must pass through, got %q %v", got, err)
	}
	if called {
		t.Fatal("ip literal must not trigger a dns lookup")
	}
	if _, err := p.ResolveAndCheck("10.0.0.1:80", spy); !errors.Is(err, ErrDestDenied) {
		t.Fatalf("private ip must stay denied, got %v", err)
	}

	// nps 自身端口对域名同样生效
	if _, err := p.ResolveAndCheck("good.example.com:19080", public); !errors.Is(err, ErrDestDenied) {
		t.Fatalf("own port must stay denied for domains, got %v", err)
	}

	// 放开内网时不解析，保持原样拨号
	p2 := NewDestPolicy(true, []int{19080})
	noResolve := func(string) ([]net.IP, error) { t.Fatal("must not resolve when private is allowed"); return nil, nil }
	if got, err = p2.ResolveAndCheck("internal.example.com:80", noResolve); err != nil || got != "internal.example.com:80" {
		t.Fatalf("allowPrivate must keep the original address, got %q %v", got, err)
	}
	if _, err := p2.ResolveAndCheck("internal.example.com:19080", noResolve); !errors.Is(err, ErrDestDenied) {
		t.Fatalf("own ports must stay denied, got %v", err)
	}

	// nil 策略直接放行
	var p3 *DestPolicy
	if got, err = p3.ResolveAndCheck("example.com:80", public); err != nil || got != "example.com:80" {
		t.Fatalf("nil policy must pass through, got %q %v", got, err)
	}
}

// Windows 上目标文件被杀毒/索引器短暂占用时 os.Rename 会报 Access is denied，
// 落盘必须先重试，再退化为直接覆盖写，不能让保存整体失败。
func TestSaveRetriesRenameOnTransientFailure(t *testing.T) {
	m, dir := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 1, Username: "a", Password: "p1", Term: TermLong})

	old := renameFile
	defer func() { renameFile = old }()
	calls := 0
	renameFile = func(from, to string) error {
		calls++
		if calls < 3 {
			return errors.New("Access is denied.")
		}
		return old(from, to)
	}

	if _, err := m.Save(Input{TunnelId: 1, Username: "b", Password: "p2", Enabled: true, Term: TermLong}); err != nil {
		t.Fatalf("临时占用时应重试成功: %v", err)
	}
	if calls < 3 {
		t.Fatalf("应至少重试 3 次，实际 %d", calls)
	}
	if got := len(NewManager(dir).List()); got != 2 {
		t.Fatalf("重试成功后应落盘 2 个账号，实际 %d", got)
	}
}

func TestSaveFallsBackWhenRenameBlocked(t *testing.T) {
	m, dir := newTestManager(t)
	mustSave(t, m, Input{TunnelId: 1, Username: "a", Password: "p1", Term: TermLong})

	old := renameFile
	defer func() { renameFile = old }()
	renameFile = func(from, to string) error { return errors.New("Access is denied.") }

	if _, err := m.Save(Input{TunnelId: 1, Username: "b", Password: "p2", Enabled: true, Term: TermLong}); err != nil {
		t.Fatalf("改名一直被占用时应退化为直接覆盖写: %v", err)
	}
	m2 := NewManager(dir)
	if got := len(m2.List()); got != 2 {
		t.Fatalf("兜底写入后应落盘 2 个账号，实际 %d", got)
	}
	if _, err := m2.Auth(1, "b", "p2"); err != nil {
		t.Fatalf("兜底写入的账号应可认证: %v", err)
	}
	if _, err := os.Stat(m.path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("临时文件应被清理，stat err=%v", err)
	}
}
