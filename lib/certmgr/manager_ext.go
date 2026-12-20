package certmgr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/notify"
)

const (
	prevCertFile = "fullchain.prev.pem"
	prevKeyFile  = "privkey.prev.pem"
)

// getNotifier 是测试可替换的通知管理器获取函数。
var getNotifier = func() *notify.Manager { return notify.GetManager() }

func prevFilesOf(c *Cert) (certFile, keyFile string) {
	if c == nil || c.CertFile == "" {
		return "", ""
	}
	dir := filepath.Dir(c.CertFile)
	return filepath.Join(dir, prevCertFile), filepath.Join(dir, prevKeyFile)
}

func containsDomainFold(list []string, d string) bool {
	for _, x := range list {
		if strings.EqualFold(x, d) {
			return true
		}
	}
	return false
}

// UpdateDomains 修改 ACME 证书的域名列表（保存后需调用 StartIssue 重新签发）。
func (m *Manager) UpdateDomains(id int, raw []string) (*Cert, error) {
	domains, err := normalizeDomainList(raw)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.issuing[id] {
		return nil, errors.New("证书正在签发中，请稍候")
	}
	c, ok := m.certs[id]
	if !ok {
		return nil, errors.New("证书不存在")
	}
	if c.Source != SourceACME {
		return nil, errors.New("只有 ACME 自动证书支持修改域名")
	}
	for _, other := range m.certs {
		if other.Id != id && other.Source == SourceACME && sameDomainSet(other.Domains, domains) {
			return nil, fmt.Errorf("已存在相同域名组合的证书 #%d", other.Id)
		}
	}
	c.Domains = domains
	if strings.TrimSpace(c.Name) == "" {
		c.Name = domains[0]
	}
	c.UpdatedAt = time.Now().Unix()
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	return c.Clone(), nil
}

// Rollback 把证书文件切换回上一版（与当前版本互换，可再次回滚回来）。
func (m *Manager) Rollback(id int) error {
	m.mu.Lock()
	if m.issuing[id] {
		m.mu.Unlock()
		return errors.New("证书正在签发中，请稍候")
	}
	c, ok := m.certs[id]
	if !ok {
		m.mu.Unlock()
		return errors.New("证书不存在")
	}
	if c.CertFile == "" || c.KeyFile == "" {
		m.mu.Unlock()
		return errors.New("证书文件尚未生成")
	}
	prevCert, prevKey := prevFilesOf(c)
	if !common.FileExists(prevCert) || !common.FileExists(prevKey) {
		m.mu.Unlock()
		return errors.New("没有可回滚的上一版证书")
	}
	pCert, err := os.ReadFile(prevCert)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("读取上一版证书失败: %v", err)
	}
	pKey, err := os.ReadFile(prevKey)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("读取上一版私钥失败: %v", err)
	}
	pair, err := tls.X509KeyPair(pCert, pKey)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("上一版证书无效，无法回滚: %v", err)
	}
	curCert, _ := os.ReadFile(c.CertFile)
	curKey, _ := os.ReadFile(c.KeyFile)
	// 交换：上一版覆盖当前版本，当前版本保留为上一版
	if err := writeFileAtomic(c.CertFile, pCert, 0644); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("写入证书失败: %v", err)
	}
	if err := writeFileAtomic(c.KeyFile, pKey, 0600); err != nil {
		_ = writeFileAtomic(c.CertFile, curCert, 0644)
		m.mu.Unlock()
		return fmt.Errorf("写入私钥失败: %v", err)
	}
	if len(curCert) > 0 && len(curKey) > 0 {
		_ = writeFileAtomic(prevCert, curCert, 0644)
		_ = writeFileAtomic(prevKey, curKey, 0600)
	}
	if leaf, perr := x509.ParseCertificate(pair.Certificate[0]); perr == nil {
		c.IssuedAt = leaf.NotBefore.Unix()
		c.ExpiresAt = leaf.NotAfter.Unix()
	}
	c.ErrorMsg = ""
	c.HasPrev = true
	c.UpdatedAt = time.Now().Unix()
	err = m.saveLocked()
	certPath, keyPath := c.CertFile, c.KeyFile
	m.mu.Unlock()
	if err != nil {
		return err
	}
	_, derr := m.RunDeploy(id)
	if derr != nil {
		return fmt.Errorf("证书已回滚，但自动分发失败: %v", derr)
	}
	_ = certPath
	_ = keyPath
	return nil
}

// splitDeployDirs 把多行目录配置拆分为列表。
func splitDeployDirs(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out
}

func runReloadCommand(cmd string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var c *exec.Cmd
	if runtime.GOOS == "windows" {
		c = exec.CommandContext(ctx, "cmd", "/C", cmd)
	} else {
		c = exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	}
	out, err := c.CombinedOutput()
	if len(out) > 2000 {
		out = out[len(out)-2000:]
	}
	return string(out), err
}

// deployCert 把证书复制到配置的目录并执行重载命令。
func (m *Manager) deployCert(certPath, keyPath string) (string, error) {
	st := m.GetSettings()
	dirs := splitDeployDirs(st.DeployDirs)
	reload := strings.TrimSpace(st.ReloadCmd)
	if len(dirs) == 0 && reload == "" {
		return "", nil
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return "读取证书失败: " + err.Error(), err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return "读取私钥失败: " + err.Error(), err
	}
	var msgs []string
	var firstErr error
	for _, d := range dirs {
		target := d
		if !filepath.IsAbs(target) {
			target = filepath.Join(m.runPath, target)
		}
		if err := os.MkdirAll(target, 0755); err != nil {
			msgs = append(msgs, fmt.Sprintf("创建目录 %s 失败: %v", target, err))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := writeFileAtomic(filepath.Join(target, "fullchain.pem"), certPEM, 0644); err != nil {
			msgs = append(msgs, fmt.Sprintf("写入 %s 失败: %v", target, err))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := writeFileAtomic(filepath.Join(target, "privkey.pem"), keyPEM, 0600); err != nil {
			msgs = append(msgs, fmt.Sprintf("写入 %s 私钥失败: %v", target, err))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		msgs = append(msgs, "已分发到 "+target)
	}
	if reload != "" {
		out, err := runReloadCommand(reload, 30*time.Second)
		if err != nil {
			msg := fmt.Sprintf("重载命令执行失败: %v", err)
			if s := strings.TrimSpace(out); s != "" {
				msg += "（" + s + "）"
			}
			msgs = append(msgs, msg)
			if firstErr == nil {
				firstErr = err
			}
		} else {
			msgs = append(msgs, "重载命令执行成功")
		}
	}
	return strings.Join(msgs, "; "), firstErr
}

// RunDeploy 立即对指定证书执行自动分发与重载命令。
func (m *Manager) RunDeploy(id int) (string, error) {
	c, ok := m.GetCert(id)
	if !ok {
		return "", errors.New("证书不存在")
	}
	if c.CertFile == "" || c.KeyFile == "" || !common.FileExists(c.CertFile) || !common.FileExists(c.KeyFile) {
		return "", errors.New("证书文件尚未生成")
	}
	msg, err := m.deployCert(c.CertFile, c.KeyFile)
	if msg != "" || err != nil {
		m.mu.Lock()
		if c2, ok := m.certs[id]; ok {
			c2.LastDeployAt = time.Now().Unix()
			if err != nil {
				c2.LastDeployMsg = "失败: " + msg
			} else {
				c2.LastDeployMsg = msg
			}
			_ = m.saveLocked()
		}
		m.mu.Unlock()
	}
	if err != nil {
		getNotifier().Enqueue(notify.EventCertDeploy, fmt.Sprintf("证书 #%d 分发失败", id),
			fmt.Sprintf("证书 #%d（%s）自动分发/重载失败：%s", id, c.PrimaryDomain(), msg))
	}
	return msg, err
}

// afterIssue 在签发/续签成功后执行自动分发并发送成功通知。
func (m *Manager) afterIssue(id int, certPath, keyPath string) {
	c, ok := m.GetCert(id)
	if !ok {
		return
	}
	msg, derr := m.deployCert(certPath, keyPath)
	if msg != "" || derr != nil {
		m.mu.Lock()
		if c2, ok := m.certs[id]; ok {
			c2.LastDeployAt = time.Now().Unix()
			if derr != nil {
				c2.LastDeployMsg = "失败: " + msg
			} else {
				c2.LastDeployMsg = msg
			}
			_ = m.saveLocked()
		}
		m.mu.Unlock()
	}
	nm := getNotifier()
	if derr != nil {
		nm.Enqueue(notify.EventCertDeploy, fmt.Sprintf("证书 #%d 分发失败", id),
			fmt.Sprintf("证书 #%d（%s）已签发，但自动分发/重载失败：%s", id, c.PrimaryDomain(), msg))
	}
	title := fmt.Sprintf("证书 #%d 签发成功", id)
	if c.RenewCount > 1 {
		title = fmt.Sprintf("证书 #%d 续签成功", id)
	}
	exp := time.Unix(c.ExpiresAt, 0).Format("2006-01-02 15:04")
	content := fmt.Sprintf("证书 #%d（%s）\n域名：%s\n到期时间：%s\n累计签发次数：%d", id, c.Name, strings.Join(c.Domains, ", "), exp, c.RenewCount)
	if msg != "" {
		content += "\n自动分发：" + msg
	}
	nm.Enqueue(notify.EventCertIssued, title, content)
}

// CheckExpiryReminders 按到期提醒阈值发送证书到期提醒（每个阈值只提醒一次）。
func (m *Manager) CheckExpiryReminders(now time.Time) {
	nm := getNotifier()
	cfg := nm.GetConfig()
	if !cfg.Enabled || !cfg.Events.CertExpire {
		return
	}
	asc := append([]int(nil), cfg.CertExpireDays...)
	sort.Ints(asc)
	for _, c := range m.ListCerts() {
		if c.ExpiresAt <= 0 {
			continue
		}
		exp := time.Unix(c.ExpiresAt, 0)
		label := c.PrimaryDomain()
		if strings.TrimSpace(c.Name) != "" {
			label = c.Name + " (" + c.PrimaryDomain() + ")"
		}
		if !now.Before(exp) {
			key := fmt.Sprintf("cert-expire:%d:%d:expired", c.Id, c.ExpiresAt)
			nm.SendOnce(key, notify.EventCertExpire, fmt.Sprintf("证书 #%d %s 已过期", c.Id, label),
				fmt.Sprintf("证书 #%d（%s）已于 %s 过期，请尽快续签或重新导入。", c.Id, label, exp.Format("2006-01-02 15:04")),
				365*24*time.Hour)
			continue
		}
		days := int(math.Ceil(exp.Sub(now).Hours() / 24))
		threshold := 0
		for _, t := range asc {
			if days <= t {
				threshold = t
				break
			}
		}
		if threshold == 0 {
			continue
		}
		key := fmt.Sprintf("cert-expire:%d:%d:%d", c.Id, c.ExpiresAt, threshold)
		content := fmt.Sprintf("证书 #%d（%s）即将到期。\n域名：%s\n到期时间：%s（剩余 %d 天）\n请确认已开启自动续期，并确保域名 80 端口可访问。",
			c.Id, label, strings.Join(c.Domains, ", "), exp.Format("2006-01-02 15:04"), days)
		nm.SendOnce(key, notify.EventCertExpire, fmt.Sprintf("证书 #%d %s 还有 %d 天到期", c.Id, label, days), content, 365*24*time.Hour)
	}
}
