package certmgr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/astaxie/beego"
)

// DiagItem 表示一项诊断结果。
type DiagItem struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Warning bool   `json:"warning,omitempty"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

// DiagResult 是一次证书诊断的完整结果。
type DiagResult struct {
	CertID  int                    `json:"cert_id"`
	Domain  string                 `json:"domain"`
	Summary map[string]interface{} `json:"summary"`
	Items   []DiagItem             `json:"items"`
}

func wildcardMatch(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	host = strings.ToLower(strings.TrimSpace(host))
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if !strings.HasSuffix(host, suffix) {
			return false
		}
		left := strings.TrimSuffix(host, suffix)
		return left != "" && !strings.Contains(left, ".")
	}
	return false
}

func localInterfaceIPs() map[string]bool {
	out := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil {
				out[ipn.IP.String()] = true
			}
		}
	}
	return out
}

func httpClientNoProxy(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

// Diagnose 对指定证书执行一站式诊断：文件/密钥、链完整性、域名解析、ACME 目录、HTTP-01 回调、HTTPS 握手。
func (m *Manager) Diagnose(id int) (*DiagResult, error) {
	c, ok := m.GetCert(id)
	if !ok {
		return nil, fmt.Errorf("证书 #%d 不存在", id)
	}
	res := &DiagResult{
		CertID:  id,
		Domain:  c.PrimaryDomain(),
		Summary: map[string]interface{}{},
	}
	add := func(it DiagItem) { res.Items = append(res.Items, it) }
	now := time.Now()
	status := m.StatusOf(c, now)
	remaining := int64(0)
	if c.ExpiresAt > 0 {
		remaining = int64((time.Unix(c.ExpiresAt, 0).Sub(now)).Hours() / 24)
		if remaining < 0 {
			remaining = 0
		}
	}
	res.Summary["status"] = status
	res.Summary["remaining_days"] = remaining
	res.Summary["source"] = c.Source
	res.Summary["domains"] = c.Domains
	res.Summary["issued_at"] = c.IssuedAt
	res.Summary["expires_at"] = c.ExpiresAt

	// 1. 证书文件与私钥
	var leaf *x509.Certificate
	var chainLen = 0
	fileOK := false
	if c.CertFile == "" || c.KeyFile == "" {
		add(DiagItem{Key: "files", Name: "证书文件与私钥", OK: false, Message: "证书文件尚未生成（证书可能还未签发成功）"})
	} else if !fileExists(c.CertFile) || !fileExists(c.KeyFile) {
		add(DiagItem{Key: "files", Name: "证书文件与私钥", OK: false, Message: "证书或私钥文件不存在"})
	} else {
		certBytes, err1 := os.ReadFile(c.CertFile)
		keyBytes, err2 := os.ReadFile(c.KeyFile)
		if err1 != nil || err2 != nil {
			add(DiagItem{Key: "files", Name: "证书文件与私钥", OK: false, Message: fmt.Sprintf("读取证书文件失败: %v / %v", err1, err2)})
		} else {
			rest := certBytes
			for {
				var blk *pem.Block
				blk, rest = pem.Decode(rest)
				if blk == nil {
					break
				}
				if blk.Type == "CERTIFICATE" {
					if certObj, err := x509.ParseCertificate(blk.Bytes); err == nil {
						if leaf == nil {
							leaf = certObj
						}
						chainLen++
					}
				}
			}
			if _, err := tls.X509KeyPair(certBytes, keyBytes); err != nil {
				add(DiagItem{Key: "files", Name: "证书文件与私钥", OK: false, Message: "证书与私钥不匹配或格式错误: " + err.Error()})
			} else if leaf == nil {
				add(DiagItem{Key: "files", Name: "证书文件与私钥", OK: false, Message: "未能从文件中解析出证书"})
			} else {
				fileOK = true
				add(DiagItem{Key: "files", Name: "证书文件与私钥", OK: true,
					Message: fmt.Sprintf("证书链共 %d 张，私钥匹配", chainLen),
					Detail:  fmt.Sprintf("签名算法: %s\n公钥类型: %s", leaf.SignatureAlgorithm, leaf.PublicKeyAlgorithm)})
			}
		}
	}

	if leaf != nil {
		res.Summary["subject"] = leaf.Subject.String()
		res.Summary["issuer"] = leaf.Issuer.String()
		res.Summary["serial"] = leaf.SerialNumber.Text(16)
		res.Summary["not_before"] = leaf.NotBefore.Unix()
		res.Summary["not_after"] = leaf.NotAfter.Unix()
		res.Summary["dns_names"] = leaf.DNSNames
		res.Summary["chain_len"] = chainLen
		res.Summary["signature_algorithm"] = leaf.SignatureAlgorithm.String()
		res.Summary["public_key_algorithm"] = leaf.PublicKeyAlgorithm.String()

		// 2. SAN 覆盖
		var miss []string
		certDomains := c.Domains
		if len(certDomains) == 0 {
			certDomains = leaf.DNSNames
		}
		for _, d := range certDomains {
			covered := false
			for _, san := range leaf.DNSNames {
				if wildcardMatch(san, d) {
					covered = true
					break
				}
			}
			if !covered && strings.EqualFold(leaf.Subject.CommonName, d) {
				covered = true
			}
			if !covered {
				miss = append(miss, d)
			}
		}
		if len(miss) > 0 {
			add(DiagItem{Key: "san", Name: "域名(SAN)覆盖", OK: false, Message: "证书未覆盖以下域名: " + strings.Join(miss, ", ")})
		} else {
			add(DiagItem{Key: "san", Name: "域名(SAN)覆盖", OK: true, Message: strings.Join(certDomains, ", "), Detail: "证书 SAN: " + strings.Join(leaf.DNSNames, ", ")})
		}

		// 3. 证书链信任验证
		inter := x509.NewCertPool()
		if chainLen > 1 {
			// 重新解析中间证书
			cb, err := os.ReadFile(c.CertFile)
			if err == nil {
				r2 := cb
				idx := 0
				for {
					var blk *pem.Block
					blk, r2 = pem.Decode(r2)
					if blk == nil {
						break
					}
					if blk.Type == "CERTIFICATE" {
						if idx > 0 {
							if ic, err := x509.ParseCertificate(blk.Bytes); err == nil {
								inter.AddCert(ic)
							}
						}
						idx++
					}
				}
			}
		}
		_, verr := leaf.Verify(x509.VerifyOptions{DNSName: c.PrimaryDomain(), Intermediates: inter})
		if verr == nil {
			add(DiagItem{Key: "trust", Name: "证书链完整性", OK: true, Message: "证书链完整且受系统根证书信任"})
		} else if c.Source == SourceManual {
			add(DiagItem{Key: "trust", Name: "证书链完整性", OK: false, Warning: true, Message: "无法通过系统根证书验证（手动证书可能为自签或缺少中间证书）: " + verr.Error()})
		} else if chainLen <= 1 {
			add(DiagItem{Key: "trust", Name: "证书链完整性", OK: false, Message: "证书文件只包含叶子证书，缺少中间证书（浏览器可能报证书链不完整）"})
		} else {
			add(DiagItem{Key: "trust", Name: "证书链完整性", OK: false, Message: "证书链验证失败: " + verr.Error()})
		}
	}

	// 4. DNS 解析
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	ips, derr := net.DefaultResolver.LookupHost(ctx, c.PrimaryDomain())
	cancel()
	if derr != nil || len(ips) == 0 {
		msg := "无法解析域名 " + c.PrimaryDomain()
		if derr != nil {
			msg += ": " + derr.Error()
		}
		add(DiagItem{Key: "dns", Name: "域名解析", OK: false, Message: msg})
	} else {
		local := localInterfaceIPs()
		hitLocal := false
		for _, ip := range ips {
			if local[ip] {
				hitLocal = true
			}
		}
		detail := "解析结果: " + strings.Join(ips, ", ")
		if hitLocal {
			detail += "（包含本机网卡 IP）"
		} else {
			detail += "（未匹配到本机网卡 IP，使用 CDN/其他服务器时请确认其回源到本机）"
		}
		add(DiagItem{Key: "dns", Name: "域名解析", OK: true, Message: "已解析到 " + strings.Join(ips, ", "), Detail: detail})
	}

	// 5. ACME 目录连通性
	if c.Source == SourceACME {
		dirURL := m.GetSettings().EffectiveDirectory()
		cli := httpClientNoProxy(10 * time.Second)
		req, _ := http.NewRequest(http.MethodGet, dirURL, nil)
		req.Header.Set("User-Agent", "nps-certmgr/1.0")
		resp, err := cli.Do(req)
		if err != nil {
			add(DiagItem{Key: "acme", Name: "ACME 目录连通性", OK: false, Message: "无法访问 ACME 目录: " + err.Error(), Detail: dirURL})
		} else {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			resp.Body.Close()
			var dir map[string]interface{}
			_ = json.Unmarshal(body, &dir)
			_, hasOrder := dir["newOrder"]
			if resp.StatusCode == 200 && hasOrder {
				add(DiagItem{Key: "acme", Name: "ACME 目录连通性", OK: true, Message: "ACME 目录可正常访问", Detail: dirURL})
			} else {
				add(DiagItem{Key: "acme", Name: "ACME 目录连通性", OK: false, Message: fmt.Sprintf("ACME 目录响应异常（HTTP %d）", resp.StatusCode), Detail: dirURL})
			}
		}

		// 6. HTTP-01 回调可达性
		probeURL := fmt.Sprintf("http://%s/.well-known/acme-challenge/__nps_diag_probe__", c.PrimaryDomain())
		probeClient := httpClientNoProxy(6 * time.Second)
		probeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
		req2, _ := http.NewRequest(http.MethodGet, probeURL, nil)
		req2.Header.Set("User-Agent", "nps-certmgr-diag/1.0")
		resp2, err2 := probeClient.Do(req2)
		if err2 != nil {
			add(DiagItem{Key: "http01", Name: "HTTP-01 回调可达性", OK: false, Message: "无法通过 80 端口访问域名: " + err2.Error(), Detail: "请确认域名解析到本机，且 80 端口已转发到 http_proxy_port"})
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 2048))
			resp2.Body.Close()
			if resp2.StatusCode == http.StatusNotFound {
				add(DiagItem{Key: "http01", Name: "HTTP-01 回调可达性", OK: true, Message: "nps 已正确响应 ACME 验证请求（未知 token 返回 404）", Detail: probeURL})
			} else {
				add(DiagItem{Key: "http01", Name: "HTTP-01 回调可达性", OK: false, Warning: true,
					Message: fmt.Sprintf("域名 80 端口可达，但返回 HTTP %d（未命中 nps 的 ACME 验证处理器，可能被其他服务或 CDN 接管）", resp2.StatusCode), Detail: probeURL})
			}
		}
	}

	// 7. HTTPS 握手与 SNI
	httpsPort := beego.AppConfig.DefaultInt("https_proxy_port", 443)
	if httpsPort <= 0 {
		httpsPort = 443
	}
	addr := net.JoinHostPort(c.PrimaryDomain(), fmt.Sprintf("%d", httpsPort))
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	conn, terr := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: c.PrimaryDomain(), MinVersion: tls.VersionTLS12})
	if terr != nil {
		add(DiagItem{Key: "tls", Name: "HTTPS 握手（SNI）", OK: false, Warning: true,
			Message: fmt.Sprintf("连接 %s 失败: %v", addr, terr.Error()),
			Detail:  "若该域名未直接解析到本机、HTTPS 端口不是 " + fmt.Sprintf("%d", httpsPort) + " 或尚未部署，可忽略此项"})
	} else {
		state := conn.ConnectionState()
		conn.Close()
		if len(state.PeerCertificates) == 0 {
			add(DiagItem{Key: "tls", Name: "HTTPS 握手（SNI）", OK: false, Message: "TLS 握手成功但未返回证书"})
		} else {
			peer := state.PeerCertificates[0]
			if leaf != nil && peer.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				add(DiagItem{Key: "tls", Name: "HTTPS 握手（SNI）", OK: true,
					Message: fmt.Sprintf("握手成功，返回的正是托管证书（TLS %s）", tls.VersionName(state.Version)),
					Detail:  "到期时间: " + peer.NotAfter.Format("2006-01-02 15:04")})
			} else {
				add(DiagItem{Key: "tls", Name: "HTTPS 握手（SNI）", OK: false, Warning: true,
					Message: "握手成功，但返回的证书与托管证书不一致（可能未绑定到主机或前方有 CDN/其他反向代理）",
					Detail:  "对端证书: " + peer.Subject.String() + " / " + peer.Issuer.String()})
			}
		}
	}

	_ = fileOK
	return res, nil
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
