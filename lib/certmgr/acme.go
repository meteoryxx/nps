package certmgr

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"github.com/astaxie/beego/logs"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/notify"
)

const (
	acmeAccountKeyFile = "acme_account.key"
	acmeHTTPTimeout    = 30 * time.Second
	acmeIssueTimeout   = 3 * time.Minute
	issuanceRetryDelay = 6 * time.Hour
)

// acmeClient builds an ACME client bound to the shared account key.
func (m *Manager) acmeClient(directoryURL string) (*acme.Client, error) {
	key, err := m.loadOrCreateAccountKey()
	if err != nil {
		return nil, err
	}
	if directoryURL == "" {
		directoryURL = m.GetSettings().EffectiveDirectory()
	}
	return &acme.Client{
		Key:          key,
		DirectoryURL: directoryURL,
		HTTPClient:   &http.Client{Timeout: acmeHTTPTimeout},
		UserAgent:    "nps-certmgr/1.0",
	}, nil
}

func (m *Manager) loadOrCreateAccountKey() (crypto.Signer, error) {
	m.accountMu.Lock()
	defer m.accountMu.Unlock()
	path := filepath.Join(m.certRoot, acmeAccountKeyFile)
	if b, err := os.ReadFile(path); err == nil {
		if err := os.Chmod(path, 0600); err != nil {
			logs.Warn("certmgr: chmod account key failed: %v", err)
		}
		if key, err := parseAccountKey(b); err == nil {
			return key, nil
		} else {
			logs.Warn("certmgr: existing ACME account key is invalid, regenerating: %v", err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.MkdirAll(m.certRoot, 0700); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, pemData, 0600); err != nil {
		return nil, err
	}
	return key, nil
}

func parseAccountKey(data []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no private key block found")
		}
		switch block.Type {
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(block.Bytes)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			signer, ok := k.(crypto.Signer)
			if !ok {
				return nil, errors.New("unsupported account key type")
			}
			return signer, nil
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(block.Bytes)
		}
	}
}

func ensureACMEAccount(ctx context.Context, client *acme.Client, email string) error {
	acct := &acme.Account{}
	if email = strings.TrimSpace(email); email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	_, err := client.Register(ctx, acct, acme.AcceptTOS)
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return err
	}
	return nil
}

// StartIssue marks a certificate as issuing and performs ACME issuance in the background.
func (m *Manager) StartIssue(id int) error {
	m.mu.Lock()
	c, ok := m.certs[id]
	if !ok {
		m.mu.Unlock()
		return errors.New("证书不存在")
	}
	if c.Source != SourceACME {
		m.mu.Unlock()
		return errors.New("只有 ACME 自动证书支持签发/续签，手动导入的证书请重新导入")
	}
	if m.issuing[id] {
		m.mu.Unlock()
		return errors.New("证书正在签发中，请稍候")
	}
	m.issuing[id] = true
	delete(m.retryAt, id)
	m.mu.Unlock()

	go func() {
		err := m.issueCert(context.Background(), id)
		var failContent string
		m.mu.Lock()
		delete(m.issuing, id)
		if c, ok := m.certs[id]; ok {
			if err != nil {
				c.ErrorMsg = err.Error()
				m.retryAt[id] = time.Now().Add(issuanceRetryDelay)
				logs.Error("certmgr: 证书 #%d (%s) 签发/续签失败: %v", id, c.PrimaryDomain(), err)
				failContent = fmt.Sprintf("证书 #%d（%s）\n域名：%s\n失败原因：%v\n系统将在约 6 小时后自动重试。", id, c.Name, strings.Join(c.Domains, ", "), err)
			}
			c.UpdatedAt = time.Now().Unix()
			_ = m.saveLocked()
		}
		m.mu.Unlock()
		if err != nil && failContent != "" {
			getNotifier().Enqueue(notify.EventCertFailed, fmt.Sprintf("证书 #%d 签发/续签失败", id), failContent)
		}
	}()
	return nil
}

// issueCert runs the full ACME HTTP-01 order flow for a certificate record.
func (m *Manager) issueCert(parent context.Context, id int) error {
	m.mu.Lock()
	c, ok := m.certs[id]
	if !ok {
		m.mu.Unlock()
		return errors.New("证书不存在")
	}
	domains := append([]string(nil), c.Domains...)
	email := c.Email
	settings := m.settings
	existingDir := ""
	if c.CertFile != "" {
		existingDir = filepath.Dir(c.CertFile)
	}
	if email == "" {
		email = settings.Email
	}
	m.mu.Unlock()
	if len(domains) == 0 {
		return errors.New("证书记录没有域名")
	}

	ctx, cancel := context.WithTimeout(parent, acmeIssueTimeout)
	defer cancel()

	client, err := m.acmeClient(settings.EffectiveDirectory())
	if err != nil {
		return fmt.Errorf("初始化 ACME 客户端失败: %v", err)
	}
	if err := m.ensureACMEAccountAdvanced(ctx, client, email, settings); err != nil {
		return fmt.Errorf("注册 ACME 账户失败: %v", err)
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domains...))
	if err != nil {
		return fmt.Errorf("创建证书订单失败: %v", err)
	}

	tokens := make([]string, 0, len(order.AuthzURLs))
	defer func() {
		for _, t := range tokens {
			m.tokens.Delete(t)
		}
	}()
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("获取域名授权失败: %v", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		if authz.Status == acme.StatusInvalid {
			return fmt.Errorf("域名 %s 的授权已失效，请稍后重试", authz.Identifier.Value)
		}
		var chal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "http-01" {
				chal = ch
				break
			}
		}
		if chal == nil {
			return fmt.Errorf("域名 %s 没有可用的 HTTP-01 验证方式（通配符域名需使用 DNS-01）", authz.Identifier.Value)
		}
		keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return fmt.Errorf("生成 HTTP-01 验证响应失败: %v", err)
		}
		m.tokens.Store(chal.Token, keyAuth)
		tokens = append(tokens, chal.Token)
		if _, err := client.Accept(ctx, chal); err != nil {
			return fmt.Errorf("提交 HTTP-01 验证失败: %v", err)
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			return fmt.Errorf("HTTP-01 验证未通过（域名 %s，请确认域名解析到本机且 80 端口可达）: %v", authz.Identifier.Value, err)
		}
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}, certKey)
	if err != nil {
		return fmt.Errorf("生成证书请求失败: %v", err)
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return fmt.Errorf("签发证书失败: %v", err)
	}
	if len(chain) == 0 {
		return errors.New("CA 返回了空证书链")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return fmt.Errorf("解析签发证书失败: %v", err)
	}
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	dir := existingDir
	if dir == "" {
		dir = m.certDirFor(id, domains[0])
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("创建证书目录失败: %v", err)
	}
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	// 续签前把当前有效证书保留为上一版，便于签发异常时一键回滚
	hasPrev := false
	if common.FileExists(certPath) && common.FileExists(keyPath) {
		if oldCert, e1 := os.ReadFile(certPath); e1 == nil {
			if oldKey, e2 := os.ReadFile(keyPath); e2 == nil {
				if _, perr := tls.X509KeyPair(oldCert, oldKey); perr == nil {
					if writeFileAtomic(filepath.Join(dir, prevCertFile), oldCert, 0644) == nil &&
						writeFileAtomic(filepath.Join(dir, prevKeyFile), oldKey, 0600) == nil {
						hasPrev = true
					}
				}
			}
		}
	}
	if err := writeFileAtomic(certPath, certPEM, 0644); err != nil {
		return fmt.Errorf("写入证书失败: %v", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0600); err != nil {
		return fmt.Errorf("写入私钥失败: %v", err)
	}

	now := time.Now().Unix()
	m.mu.Lock()
	if c2, ok := m.certs[id]; ok {
		c2.CertFile = certPath
		c2.KeyFile = keyPath
		c2.IssuedAt = leaf.NotBefore.Unix()
		c2.ExpiresAt = leaf.NotAfter.Unix()
		c2.ErrorMsg = ""
		c2.LastRenewAt = now
		c2.UpdatedAt = now
		c2.RenewCount++
		if hasPrev {
			c2.HasPrev = true
		}
		m.saveLocked()
	}
	delete(m.retryAt, id)
	m.mu.Unlock()
	m.afterIssue(id, certPath, keyPath)
	logs.Info("certmgr: 证书 #%d (%s) 签发/续签成功，有效期至 %s", id, domains[0], leaf.NotAfter.Format("2006-01-02"))
	return nil
}

// HandleHTTPChallenge answers ACME HTTP-01 validation requests on the proxy HTTP server.
// It returns true when the request was handled (including 404 for unknown tokens on the challenge path).
func HandleHTTPChallenge(w http.ResponseWriter, r *http.Request) bool {
	return GetManager().HandleHTTPChallenge(w, r)
}

// HandleHTTPChallenge answers HTTP-01 challenge tokens owned by this manager.
func (m *Manager) HandleHTTPChallenge(w http.ResponseWriter, r *http.Request) bool {
	const prefix = "/.well-known/acme-challenge/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, prefix)
	// tokens never contain a slash; reject nested paths early.
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return true
	}
	if v, ok := m.tokens.Load(token); ok {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(v.(string)))
		return true
	}
	http.NotFound(w, r)
	return true
}

// StartRenewLoop launches the background auto-renewal checker once.
func StartRenewLoop() {
	m := GetManager()
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()
	go m.renewLoop()
}

func (m *Manager) renewLoop() {
	// Give the HTTP proxy listener a moment to come up before the first check.
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-timer.C:
			now := time.Now()
			m.CheckRenewals(now)
			m.CheckExpiryReminders(now)
			m.mu.Lock()
			interval := m.settings.CheckIntervalMinutes
			m.mu.Unlock()
			if interval <= 0 {
				interval = DefaultCheckIntervalMinutes
			}
			timer.Reset(time.Duration(interval) * time.Minute)
		}
	}
}

// CheckRenewals triggers issuance for every auto-renew certificate close to expiry.
func (m *Manager) CheckRenewals(now time.Time) {
	m.mu.Lock()
	renewDays := m.settings.RenewBeforeDays
	var due []int
	for id, c := range m.certs {
		if c.Source != SourceACME || !c.AutoRenew || m.issuing[id] {
			continue
		}
		if c.ExpiresAt > 0 {
			renewAt := time.Unix(c.ExpiresAt, 0).AddDate(0, 0, -renewDays)
			if now.Before(renewAt) {
				continue
			}
		}
		if rt, ok := m.retryAt[id]; ok && now.Before(rt) {
			continue
		}
		due = append(due, id)
	}
	starter := m.startIssueFn
	m.mu.Unlock()
	if starter == nil {
		starter = m.StartIssue
	}
	for _, id := range due {
		if err := starter(id); err != nil {
			logs.Warn("certmgr: 自动续签 #%d 跳过: %v", id, err)
		}
	}
}
