package certmgr

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"ehang.io/nps/lib/common"
	"github.com/astaxie/beego/logs"
)

const (
	SourceACME   = "acme"
	SourceManual = "manual"

	StatusValid    = "valid"
	StatusExpiring = "expiring"
	StatusExpired  = "expired"
	StatusIssuing  = "issuing"
	StatusError    = "error"
	StatusPending  = "pending"

	DefaultDirectoryURL         = "https://acme-v02.api.letsencrypt.org/directory"
	StagingDirectoryURL         = "https://acme-staging-v02.api.letsencrypt.org/directory"
	DefaultRenewBeforeDays      = 30
	DefaultCheckIntervalMinutes = 30
	MaxSANs                     = 20
)

// Cert describes a managed HTTPS certificate (ACME-issued or manually imported).
type Cert struct {
	Id          int      `json:"id"`
	Name        string   `json:"name"`
	Domains     []string `json:"domains"`
	Email       string   `json:"email,omitempty"`
	Source      string   `json:"source"`
	CertFile    string   `json:"cert_file"`
	KeyFile     string   `json:"key_file"`
	AutoRenew   bool     `json:"auto_renew"`
	ErrorMsg    string   `json:"error,omitempty"`
	IssuedAt    int64    `json:"issued_at"`
	ExpiresAt   int64    `json:"expires_at"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
	LastRenewAt int64    `json:"last_renew_at"`
	RenewCount  int      `json:"renew_count"`
	// 上一版证书保留与自动分发状态
	HasPrev       bool   `json:"has_prev,omitempty"`
	LastDeployAt  int64  `json:"last_deploy_at,omitempty"`
	LastDeployMsg string `json:"last_deploy_msg,omitempty"`
}

// Clone returns a shallow copy with an independent Domains slice.
func (c *Cert) Clone() *Cert {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Domains = append([]string(nil), c.Domains...)
	return &cp
}

// PrimaryDomain returns the first domain of the certificate.
func (c *Cert) PrimaryDomain() string {
	if len(c.Domains) > 0 {
		return c.Domains[0]
	}
	return ""
}

// HasDomain reports whether domain is one of the certificate identifiers.
func (c *Cert) HasDomain(domain string) bool {
	for _, d := range c.Domains {
		if strings.EqualFold(d, domain) {
			return true
		}
	}
	return false
}

// Settings holds global ACME settings.
type Settings struct {
	Email                string `json:"email"`
	UseStaging           bool   `json:"use_staging"`
	CustomDirectoryURL   string `json:"custom_directory_url"`
	RenewBeforeDays      int    `json:"renew_before_days"`
	CheckIntervalMinutes int    `json:"check_interval_minutes"`
	// 外部账户绑定（ZeroSSL / Google Trust Services 等需要 EAB 的 CA）
	EABKID     string `json:"eab_kid,omitempty"`
	EABHMACKey string `json:"eab_hmac_key,omitempty"`
	// 续签成功后自动分发：目标目录（每行一个）与重载命令
	DeployDirs string `json:"deploy_dirs,omitempty"`
	ReloadCmd  string `json:"reload_cmd,omitempty"`
}

func (s *Settings) normalize() {
	if s.RenewBeforeDays <= 0 {
		s.RenewBeforeDays = DefaultRenewBeforeDays
	}
	if s.RenewBeforeDays > 89 {
		s.RenewBeforeDays = 89
	}
	if s.CheckIntervalMinutes <= 0 {
		s.CheckIntervalMinutes = DefaultCheckIntervalMinutes
	}
	if s.CheckIntervalMinutes < 5 {
		s.CheckIntervalMinutes = 5
	}
	if s.CheckIntervalMinutes > 1440 {
		s.CheckIntervalMinutes = 1440
	}
	s.Email = strings.TrimSpace(s.Email)
	s.CustomDirectoryURL = strings.TrimSpace(s.CustomDirectoryURL)
	s.EABKID = strings.TrimSpace(s.EABKID)
	s.EABHMACKey = strings.TrimSpace(s.EABHMACKey)
	s.ReloadCmd = strings.TrimSpace(s.ReloadCmd)
	// 分发目录：逐行去空白、去重
	var dirs []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(s.DeployDirs, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		dirs = append(dirs, line)
	}
	s.DeployDirs = strings.Join(dirs, "\n")
}

// EffectiveDirectory returns the ACME directory URL currently in effect.
func (s Settings) EffectiveDirectory() string {
	if s.CustomDirectoryURL != "" {
		return s.CustomDirectoryURL
	}
	if s.UseStaging {
		return StagingDirectoryURL
	}
	return DefaultDirectoryURL
}

type storeData struct {
	NextID   int      `json:"next_id"`
	Settings Settings `json:"settings"`
	Certs    []*Cert  `json:"certs"`
}

// Manager owns the certificate store and the ACME issuance state.
type Manager struct {
	mu        sync.Mutex
	accountMu sync.Mutex

	runPath  string
	metaPath string
	certRoot string

	certs    map[int]*Cert
	nextID   int
	settings Settings
	issuing  map[int]bool
	retryAt  map[int]time.Time

	tokens sync.Map // HTTP-01 token -> key authorization

	started bool
	stopCh  chan struct{}

	// startIssueFn is overridable in tests to observe auto-renew decisions.
	startIssueFn func(int) error
}

var (
	defaultOnce sync.Once
	defaultMgr  *Manager
)

// GetManager returns the process-wide certificate manager anchored at the nps run path.
func GetManager() *Manager {
	defaultOnce.Do(func() {
		defaultMgr = NewManager(common.GetRunPath())
	})
	return defaultMgr
}

// NewManager creates a manager rooted at runPath (used directly by tests).
func NewManager(runPath string) *Manager {
	if abs, err := filepath.Abs(runPath); err == nil {
		runPath = abs
	}
	m := &Manager{
		runPath:  runPath,
		metaPath: filepath.Join(runPath, "conf", "certs.json"),
		certRoot: filepath.Join(runPath, "conf", "certs"),
		certs:    make(map[int]*Cert),
		issuing:  make(map[int]bool),
		retryAt:  make(map[int]time.Time),
		stopCh:   make(chan struct{}),
	}
	m.settings = Settings{RenewBeforeDays: DefaultRenewBeforeDays, CheckIntervalMinutes: DefaultCheckIntervalMinutes}
	m.load()
	return m
}

// Stop terminates the renewal loop (primarily for tests).
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		close(m.stopCh)
		m.started = false
	}
}

func (m *Manager) load() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, err := os.ReadFile(m.metaPath); err == nil {
		var sd storeData
		if err := json.Unmarshal(b, &sd); err == nil {
			for _, c := range sd.Certs {
				if c == nil || c.Id <= 0 {
					continue
				}
				if c.Source == "" {
					c.Source = SourceManual
				}
				m.certs[c.Id] = c
				if c.Id >= m.nextID {
					m.nextID = c.Id + 1
				}
				if m.retryAt == nil {
					m.retryAt = make(map[int]time.Time)
				}
			}
			m.settings = sd.Settings
			if sd.NextID > m.nextID {
				m.nextID = sd.NextID
			}
		} else {
			logs.Error("certmgr: parse %s failed: %v", m.metaPath, err)
		}
	}
	m.settings.normalize()
	for _, c := range m.certs {
		now := time.Now().Unix()
		if c.CreatedAt == 0 {
			c.CreatedAt = now
		}
		if c.UpdatedAt == 0 {
			c.UpdatedAt = c.CreatedAt
		}
		if leaf, ok := readCertLeaf(c.CertFile); ok {
			c.IssuedAt = leaf.NotBefore.Unix()
			c.ExpiresAt = leaf.NotAfter.Unix()
			if len(c.Domains) == 0 {
				c.Domains = certificateDomains(leaf)
			}
		}
		c.HasPrev = false
		if c.CertFile != "" {
			dir := filepath.Dir(c.CertFile)
			if common.FileExists(filepath.Join(dir, prevCertFile)) && common.FileExists(filepath.Join(dir, prevKeyFile)) {
				c.HasPrev = true
			}
		}
	}
}

// saveLocked persists metadata. The caller must hold m.mu.
func (m *Manager) saveLocked() error {
	sd := storeData{NextID: m.nextID, Settings: m.settings}
	ids := make([]int, 0, len(m.certs))
	for id := range m.certs {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	for _, id := range ids {
		sd.Certs = append(sd.Certs, m.certs[id])
	}
	b, err := json.MarshalIndent(sd, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.metaPath), 0755); err != nil {
		return err
	}
	tmp := m.metaPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.metaPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ListCerts returns copies of all certificate records ordered by ID.
func (m *Manager) ListCerts() []*Cert {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]int, 0, len(m.certs))
	for id := range m.certs {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	out := make([]*Cert, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.certs[id].Clone())
	}
	return out
}

// GetCert returns a copy of the certificate record.
func (m *Manager) GetCert(id int) (*Cert, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.certs[id]
	if !ok {
		return nil, false
	}
	return c.Clone(), true
}

// GetSettings returns the current ACME settings.
func (m *Manager) GetSettings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings
}

// SaveSettings normalizes and persists ACME settings.
func (m *Manager) SaveSettings(st Settings) (Settings, error) {
	st.Email = strings.TrimSpace(st.Email)
	st.CustomDirectoryURL = strings.TrimSpace(st.CustomDirectoryURL)
	if st.CustomDirectoryURL != "" {
		if !strings.HasPrefix(st.CustomDirectoryURL, "https://") && !strings.HasPrefix(st.CustomDirectoryURL, "http://") {
			return st, errors.New("ACME 目录地址必须以 http:// 或 https:// 开头")
		}
	}
	if st.RenewBeforeDays < 1 || st.RenewBeforeDays > 60 {
		return st, errors.New("提前续签天数需在 1-60 之间")
	}
	if st.CheckIntervalMinutes < 5 || st.CheckIntervalMinutes > 1440 {
		return st, errors.New("自动检查间隔需在 5-1440 分钟之间")
	}
	if (strings.TrimSpace(st.EABKID) == "") != (strings.TrimSpace(st.EABHMACKey) == "") {
		return st, errors.New("EAB 的 KID 与 HMAC Key 必须同时填写或同时留空")
	}
	st.normalize()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings = st
	if err := m.saveLocked(); err != nil {
		return st, err
	}
	return st, nil
}

// SetAutoRenew updates a certificate's auto-renew flag.
func (m *Manager) SetAutoRenew(id int, auto bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.certs[id]
	if !ok {
		return errors.New("证书不存在")
	}
	c.AutoRenew = auto
	c.UpdatedAt = time.Now().Unix()
	return m.saveLocked()
}

// IsIssuing reports whether the certificate currently has an issuance in flight.
func (m *Manager) IsIssuing(id int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.issuing[id]
}

// StatusOf computes the effective UI status of a certificate.
func (m *Manager) StatusOf(c *Cert, now time.Time) string {
	if c == nil {
		return StatusError
	}
	m.mu.Lock()
	issuing := m.issuing[c.Id]
	renewDays := m.settings.RenewBeforeDays
	m.mu.Unlock()
	if issuing {
		return StatusIssuing
	}
	if c.ErrorMsg != "" {
		return StatusError
	}
	if c.ExpiresAt == 0 {
		return StatusPending
	}
	if now.Unix() >= c.ExpiresAt {
		return StatusExpired
	}
	if (c.ExpiresAt-now.Unix())/86400 < int64(renewDays) {
		return StatusExpiring
	}
	return StatusValid
}

// CreateCert registers a new certificate record (files are filled after issuance/import).
func (m *Manager) CreateCert(domains []string, email, name string, autoRenew bool, source string) (*Cert, error) {
	domains, err := normalizeDomainList(domains)
	if err != nil {
		return nil, err
	}
	if source == "" {
		source = SourceACME
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Reject exact duplicate domain sets to avoid accidental repeated orders.
	for _, existing := range m.certs {
		if existing.Source == source && sameDomainSet(existing.Domains, domains) {
			return nil, fmt.Errorf("已存在相同域名组合的证书 #%d，请直接对已有证书执行续签", existing.Id)
		}
	}
	id := m.nextID
	if id <= 0 {
		id = 1
	}
	m.nextID = id + 1
	now := time.Now().Unix()
	if name == "" {
		name = domains[0]
	}
	if email == "" {
		email = m.settings.Email
	}
	c := &Cert{
		Id:        id,
		Name:      strings.TrimSpace(name),
		Domains:   domains,
		Email:     strings.TrimSpace(email),
		Source:    source,
		AutoRenew: autoRenew,
		CreatedAt: now,
		UpdatedAt: now,
	}
	m.certs[id] = c
	if err := m.saveLocked(); err != nil {
		delete(m.certs, id)
		return nil, err
	}
	cp := c.Clone()
	return cp, nil
}

// DeleteCert removes a certificate record and its managed directory.
func (m *Manager) DeleteCert(id int) error {
	m.mu.Lock()
	c, ok := m.certs[id]
	if !ok {
		m.mu.Unlock()
		return errors.New("证书不存在")
	}
	if m.issuing[id] {
		m.mu.Unlock()
		return errors.New("证书正在签发中，请等待完成后再删除")
	}
	delete(m.certs, id)
	delete(m.retryAt, id)
	if err := m.saveLocked(); err != nil {
		m.certs[id] = c
		m.mu.Unlock()
		return err
	}
	// Remove only files inside the managed certificate directory.
	dir := ""
	if c.CertFile != "" {
		dir = filepath.Dir(c.CertFile)
	} else if c.KeyFile != "" {
		dir = filepath.Dir(c.KeyFile)
	}
	root := m.certRoot + string(filepath.Separator)
	m.mu.Unlock()
	if dir != "" && strings.HasPrefix(dir+string(filepath.Separator), root) {
		_ = os.RemoveAll(dir)
	}
	return nil
}

// ResolveCertFiles returns the certificate/key paths for a managed certificate.
func (m *Manager) ResolveCertFiles(id int) (certFile, keyFile string, err error) {
	m.mu.Lock()
	c, ok := m.certs[id]
	if !ok {
		m.mu.Unlock()
		return "", "", errors.New("托管证书不存在")
	}
	certFile, keyFile = c.CertFile, c.KeyFile
	m.mu.Unlock()
	if certFile == "" || keyFile == "" {
		return "", "", errors.New("证书文件尚未生成")
	}
	if !common.FileExists(certFile) || !common.FileExists(keyFile) {
		return "", "", errors.New("证书文件不存在，可能已被清理")
	}
	return certFile, keyFile, nil
}

// GetHostCertFiles resolves the certificate used by a host record.
func GetHostCertFiles(certId int) (certFile, keyFile string, err error) {
	return GetManager().ResolveCertFiles(certId)
}

// ImportManual validates a pasted certificate/key pair and stores it as a managed certificate.
func (m *Manager) ImportManual(name, certPEM, keyPEM string) (*Cert, error) {
	certPEM = strings.TrimSpace(certPEM)
	keyPEM = strings.TrimSpace(keyPEM)
	if certPEM == "" || keyPEM == "" {
		return nil, errors.New("证书内容和私钥内容都不能为空")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("证书或私钥格式错误/不匹配: %v", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("证书内容为空")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("解析证书失败: %v", err)
	}
	domains := certificateDomains(leaf)
	if len(domains) == 0 {
		return nil, errors.New("无法从证书中解析域名")
	}
	domains, err = normalizeDomainList(domains)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	id := m.nextID
	if id <= 0 {
		id = 1
	}
	m.nextID = id + 1
	now := time.Now().Unix()
	if name == "" {
		name = domains[0]
	}
	dir := m.certDirFor(id, domains[0])
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	if err := os.MkdirAll(dir, 0700); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if err := writeFileAtomic(certPath, []byte(certPEM+"\n"), 0644); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if err := writeFileAtomic(keyPath, []byte(keyPEM+"\n"), 0600); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	c := &Cert{
		Id:        id,
		Name:      strings.TrimSpace(name),
		Domains:   domains,
		Source:    SourceManual,
		CertFile:  certPath,
		KeyFile:   keyPath,
		AutoRenew: false,
		IssuedAt:  leaf.NotBefore.Unix(),
		ExpiresAt: leaf.NotAfter.Unix(),
		CreatedAt: now,
		UpdatedAt: now,
	}
	m.certs[id] = c
	if err := m.saveLocked(); err != nil {
		delete(m.certs, id)
		m.mu.Unlock()
		_ = os.RemoveAll(dir)
		return nil, err
	}
	cp := c.Clone()
	m.mu.Unlock()
	return cp, nil
}

func (m *Manager) certDirFor(id int, domain string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(domain) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	name := b.String()
	if len(name) > 80 {
		name = name[:80]
	}
	return filepath.Join(m.certRoot, fmt.Sprintf("c%d_%s", id, name))
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readCertLeaf(path string) (*x509.Certificate, bool) {
	if path == "" {
		return nil, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return nil, false
		}
		if block.Type == "CERTIFICATE" {
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, false
			}
			return leaf, true
		}
	}
}

func certificateDomains(leaf *x509.Certificate) []string {
	if leaf == nil {
		return nil
	}
	out := make([]string, 0, len(leaf.DNSNames)+1)
	seen := map[string]bool{}
	for _, d := range leaf.DNSNames {
		d = strings.TrimSpace(strings.ToLower(d))
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	if len(out) == 0 && leaf.Subject.CommonName != "" {
		cn := strings.TrimSpace(strings.ToLower(leaf.Subject.CommonName))
		if cn != "" && net.ParseIP(cn) == nil {
			out = append(out, cn)
		}
	}
	return out
}

var domainLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeDomain validates and canonicalizes a single domain name.
func NormalizeDomain(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	if d == "" {
		return "", errors.New("域名不能为空")
	}
	if strings.Contains(d, "://") {
		u, err := url.Parse(d)
		if err != nil {
			return "", fmt.Errorf("无效的域名: %s", raw)
		}
		d = u.Hostname()
	} else {
		if i := strings.Index(d, "/"); i >= 0 {
			d = d[:i]
		}
		if h, _, err := net.SplitHostPort(d); err == nil {
			d = h
		}
	}
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	if strings.HasPrefix(d, "*.") || strings.Contains(d, "*") {
		return "", errors.New("不支持通配符域名（HTTP-01 验证不支持 *.domain，请填写具体域名）")
	}
	if net.ParseIP(d) != nil {
		return "", errors.New("不支持 IP 地址申请，请填写域名")
	}
	if len(d) > 253 || !strings.Contains(d, ".") {
		return "", fmt.Errorf("无效的域名: %s", raw)
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if len(l) > 63 || !domainLabelRe.MatchString(l) {
			return "", fmt.Errorf("无效的域名: %s", raw)
		}
	}
	return d, nil
}

// NormalizeDomains parses a comma/whitespace separated domain list.
func NormalizeDomains(raw string) ([]string, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	return normalizeDomainList(parts)
}

func normalizeDomainList(parts []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		d, err := NormalizeDomain(p)
		if err != nil {
			return nil, err
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, errors.New("至少填写一个域名")
	}
	if len(out) > MaxSANs {
		return nil, fmt.Errorf("单张证书最多支持 %d 个域名", MaxSANs)
	}
	return out, nil
}

func sameDomainSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	sort.Strings(as)
	sort.Strings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}
