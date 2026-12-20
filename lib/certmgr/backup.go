package certmgr

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"ehang.io/nps/lib/common"
	"golang.org/x/crypto/pbkdf2"
)

const backupMagic = "NPSENC1"

type backupCert struct {
	Name       string   `json:"name"`
	Domains    []string `json:"domains"`
	Email      string   `json:"email,omitempty"`
	Source     string   `json:"source"`
	AutoRenew  bool     `json:"auto_renew"`
	RenewCount int      `json:"renew_count"`
	CertRel    string   `json:"cert_rel"`
	KeyRel     string   `json:"key_rel"`
}

type backupBundle struct {
	Version    int               `json:"version"`
	ExportedAt int64             `json:"exported_at"`
	Settings   Settings          `json:"settings"`
	Certs      []*backupCert     `json:"certs"`
	Files      map[string]string `json:"files"`
}

// ExportEncrypted 导出全部托管证书（含私钥、账户密钥、上一版证书）为密码加密的备份文件。
func (m *Manager) ExportEncrypted(password string) ([]byte, error) {
	password = strings.TrimSpace(password)
	if len(password) < 6 {
		return nil, errors.New("导出密码至少需要 6 位")
	}
	files := map[string]string{}
	if err := filepath.Walk(m.certRoot, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(m.certRoot, p)
		if rerr != nil {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		files[filepath.ToSlash(rel)] = base64.StdEncoding.EncodeToString(b)
		return nil
	}); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("读取证书目录失败: %v", err)
	}
	m.mu.Lock()
	bundle := backupBundle{
		Version:    1,
		ExportedAt: time.Now().Unix(),
		Settings:   m.settings,
		Files:      files,
	}
	for _, c := range m.ListCertsLocked() {
		bc := &backupCert{
			Name:       c.Name,
			Domains:    append([]string(nil), c.Domains...),
			Email:      c.Email,
			Source:     c.Source,
			AutoRenew:  c.AutoRenew,
			RenewCount: c.RenewCount,
		}
		if c.CertFile != "" {
			if rel, err := filepath.Rel(m.certRoot, c.CertFile); err == nil && !strings.HasPrefix(rel, "..") {
				bc.CertRel = filepath.ToSlash(rel)
			}
		}
		if c.KeyFile != "" {
			if rel, err := filepath.Rel(m.certRoot, c.KeyFile); err == nil && !strings.HasPrefix(rel, "..") {
				bc.KeyRel = filepath.ToSlash(rel)
			}
		}
		bundle.Certs = append(bundle.Certs, bc)
	}
	m.mu.Unlock()
	plain, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key := pbkdf2.Key([]byte(password), salt, 100000, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, []byte("nps-cert-backup"))
	out := make([]byte, 0, len(backupMagic)+len(salt)+len(nonce)+len(ct))
	out = append(out, []byte(backupMagic)...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// ListCertsLocked 是供内部在持锁时获取证书副本使用的辅助方法（调用方需持锁）。
// 这里复用 ListCerts 会死锁，故单独提供（仅内部使用）。
func (m *Manager) ListCertsLocked() []*Cert {
	out := make([]*Cert, 0, len(m.certs))
	for _, c := range m.certs {
		out = append(out, c.Clone())
	}
	return out
}

// ImportEncrypted 导入加密备份，按域名去重（已存在的跳过），新证书分配新的 ID。
func (m *Manager) ImportEncrypted(data []byte, password string) (added, skipped int, err error) {
	if len(data) < len(backupMagic)+16+12 {
		return 0, 0, errors.New("备份文件格式不正确或已损坏")
	}
	if string(data[:len(backupMagic)]) != backupMagic {
		return 0, 0, errors.New("不是 nps 证书备份文件")
	}
	salt := data[len(backupMagic) : len(backupMagic)+16]
	nonce := data[len(backupMagic)+16 : len(backupMagic)+28]
	ct := data[len(backupMagic)+28:]
	key := pbkdf2.Key([]byte(password), salt, 100000, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, 0, err
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte("nps-cert-backup"))
	if err != nil {
		return 0, 0, errors.New("解密失败：密码错误或备份文件已损坏")
	}
	var bundle backupBundle
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return 0, 0, fmt.Errorf("解析备份内容失败: %v", err)
	}
	if bundle.Version != 1 {
		return 0, 0, fmt.Errorf("不支持的备份版本: %d", bundle.Version)
	}
	// ACME 账户密钥：仅当本机不存在时写入
	if b64, ok := bundle.Files[acmeAccountKeyFile]; ok {
		if raw, derr := base64.StdEncoding.DecodeString(b64); derr == nil && len(raw) > 0 {
			accPath := filepath.Join(m.certRoot, acmeAccountKeyFile)
			if !common.FileExists(accPath) {
				_ = os.MkdirAll(m.certRoot, 0700)
				_ = writeFileAtomic(accPath, raw, 0600)
			}
		}
	}
	for _, bc := range bundle.Certs {
		if bc == nil || len(bc.Domains) == 0 {
			skipped++
			continue
		}
		domains, derr := normalizeDomainList(bc.Domains)
		if derr != nil {
			skipped++
			continue
		}
		source := bc.Source
		if source == "" {
			source = SourceManual
		}
		dirBase := path.Dir(filepath.ToSlash(bc.CertRel))
		if dirBase == "." || dirBase == "/" {
			dirBase = ""
		}
		prefix := ""
		if dirBase != "" {
			prefix = dirBase + "/"
		}
		allowed := map[string]bool{"fullchain.pem": true, "privkey.pem": true, prevCertFile: true, prevKeyFile: true}
		written := map[string][]byte{}
		for rel, b64 := range bundle.Files {
			if !strings.HasPrefix(rel, prefix) {
				continue
			}
			name := strings.TrimPrefix(rel, prefix)
			if !allowed[name] || strings.Contains(name, "/") {
				continue
			}
			raw, derr := base64.StdEncoding.DecodeString(b64)
			if derr == nil {
				written[name] = raw
			}
		}
		certData, keyData := written["fullchain.pem"], written["privkey.pem"]
		if len(certData) == 0 || len(keyData) == 0 {
			skipped++
			continue
		}
		pair, perr := tls.X509KeyPair(certData, keyData)
		if perr != nil {
			skipped++
			continue
		}
		leaf, lerr := x509.ParseCertificate(pair.Certificate[0])
		if lerr != nil {
			skipped++
			continue
		}

		m.mu.Lock()
		dup := false
		for _, ex := range m.certs {
			if ex.Source == source && sameDomainSet(ex.Domains, domains) {
				dup = true
				break
			}
		}
		if dup {
			m.mu.Unlock()
			skipped++
			continue
		}
		id := m.nextID
		if id <= 0 {
			id = 1
		}
		newDir := m.certDirFor(id, domains[0])
		if err := os.MkdirAll(newDir, 0700); err != nil {
			m.mu.Unlock()
			return added, skipped, err
		}
		certPath := filepath.Join(newDir, "fullchain.pem")
		keyPath := filepath.Join(newDir, "privkey.pem")
		if err := writeFileAtomic(certPath, certData, 0644); err != nil {
			m.mu.Unlock()
			return added, skipped, err
		}
		if err := writeFileAtomic(keyPath, keyData, 0600); err != nil {
			m.mu.Unlock()
			return added, skipped, err
		}
		hasPrev := false
		if pv := written[prevCertFile]; len(pv) > 0 {
			if pk := written[prevKeyFile]; len(pk) > 0 {
				if _, perr := tls.X509KeyPair(pv, pk); perr == nil {
					_ = writeFileAtomic(filepath.Join(newDir, prevCertFile), pv, 0644)
					_ = writeFileAtomic(filepath.Join(newDir, prevKeyFile), pk, 0600)
					hasPrev = true
				}
			}
		}
		now := time.Now().Unix()
		nc := &Cert{
			Id:          id,
			Name:        strings.TrimSpace(bc.Name),
			Domains:     domains,
			Email:       strings.TrimSpace(bc.Email),
			Source:      source,
			CertFile:    certPath,
			KeyFile:     keyPath,
			AutoRenew:   bc.AutoRenew,
			IssuedAt:    leaf.NotBefore.Unix(),
			ExpiresAt:   leaf.NotAfter.Unix(),
			CreatedAt:   now,
			UpdatedAt:   now,
			RenewCount:  bc.RenewCount,
			HasPrev:     hasPrev,
		}
		if nc.Name == "" {
			nc.Name = domains[0]
		}
		m.certs[id] = nc
		m.nextID = id + 1
		if err := m.saveLocked(); err != nil {
			delete(m.certs, id)
			m.mu.Unlock()
			return added, skipped, err
		}
		added++
		m.mu.Unlock()
	}
	return added, skipped, nil
}
