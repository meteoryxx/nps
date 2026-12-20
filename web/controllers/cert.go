package controllers

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"ehang.io/nps/lib/certmgr"
	"ehang.io/nps/lib/file"
	"github.com/astaxie/beego"
)

// CertController 管理域名代理的 HTTPS 证书（ACME 免费证书申请/续签 + 手动导入 + 主机绑定）
type CertController struct {
	BaseController
}

func (s *CertController) isAdminSession() bool {
	return s.IsAdmin()
}

func (s *CertController) denyIfNotAdminJSON() bool {
	if s.isAdminSession() {
		return false
	}
	s.Data["json"] = map[string]interface{}{"status": 0, "msg": "无权限：仅管理员可管理证书"}
	s.ServeJSON()
	return true
}

func (s *CertController) requirePost() bool {
	if s.Ctx.Request.Method == "POST" {
		return true
	}
	s.Data["json"] = map[string]interface{}{"status": 0, "msg": "仅支持 POST 请求"}
	s.ServeJSON()
	return false
}

// Index 渲染证书管理页面
func (s *CertController) Index() {
	if !s.isAdminSession() {
		s.Redirect(beego.AppConfig.String("web_base_url")+"/index/index", 302)
		return
	}
	s.Data["menu"] = "cert"
	s.SetInfo("cert")
	s.Data["httpProxyPort"] = beego.AppConfig.String("http_proxy_port")
	s.Data["httpsProxyPort"] = beego.AppConfig.String("https_proxy_port")
	s.Data["prefillDomain"] = s.GetString("domain")
	s.display("cert/index")
}

func (s *CertController) certRow(mgr *certmgr.Manager, c *certmgr.Cert, now time.Time) map[string]interface{} {
	status := mgr.StatusOf(c, now)
	remaining := int64(0)
	if c.ExpiresAt > 0 {
		remaining = (c.ExpiresAt - now.Unix()) / 86400
		if remaining < 0 {
			remaining = 0
		}
	}
	return map[string]interface{}{
		"id":            c.Id,
		"name":          c.Name,
		"domains":       c.Domains,
		"domain":        c.PrimaryDomain(),
		"email":         c.Email,
		"source":        c.Source,
		"auto_renew":    c.AutoRenew,
		"error":         c.ErrorMsg,
		"issued_at":     c.IssuedAt,
		"expires_at":    c.ExpiresAt,
		"created_at":    c.CreatedAt,
		"updated_at":    c.UpdatedAt,
		"last_renew_at": c.LastRenewAt,
		"renew_count":   c.RenewCount,
		"cert_file":     c.CertFile,
		"key_file":      c.KeyFile,
		"status":        status,
		"remaining_days": remaining,
	}
}

// List 返回证书列表、统计与 ACME 设置
func (s *CertController) List() {
	if s.denyIfNotAdminJSON() {
		return
	}
	mgr := certmgr.GetManager()
	certs := mgr.ListCerts()
	now := time.Now()

	bound := make(map[int][]map[string]interface{})
	file.GetDb().JsonDb.Hosts.Range(func(_, v interface{}) bool {
		h, ok := v.(*file.Host)
		if !ok || h == nil || h.CertId <= 0 {
			return true
		}
		bound[h.CertId] = append(bound[h.CertId], map[string]interface{}{
			"id":     h.Id,
			"host":   h.Host,
			"scheme": h.Scheme,
		})
		return true
	})

	summary := map[string]int{"total": 0, "valid": 0, "expiring": 0, "expired": 0, "error": 0, "issuing": 0, "pending": 0}
	rows := make([]map[string]interface{}, 0, len(certs))
	for _, c := range certs {
		row := s.certRow(mgr, c, now)
		status, _ := row["status"].(string)
		summary["total"]++
		if _, ok := summary[status]; ok {
			summary[status]++
		}
		if hosts, ok := bound[c.Id]; ok {
			sort.Slice(hosts, func(i, j int) bool {
				return fmt.Sprint(hosts[i]["host"]) < fmt.Sprint(hosts[j]["host"])
			})
			row["bound_hosts"] = hosts
		} else {
			row["bound_hosts"] = []interface{}{}
		}
		rows = append(rows, row)
	}

	settings := mgr.GetSettings()
	s.Data["json"] = map[string]interface{}{
		"status": 1,
		"data": map[string]interface{}{
			"certs":            rows,
			"settings":         settings,
			"summary":          summary,
			"directory_url":    settings.EffectiveDirectory(),
			"http_proxy_port":  beego.AppConfig.String("http_proxy_port"),
			"https_proxy_port": beego.AppConfig.String("https_proxy_port"),
		},
	}
	s.ServeJSON()
}

// Options 供主机编辑页选择托管证书
func (s *CertController) Options() {
	if s.denyIfNotAdminJSON() {
		return
	}
	mgr := certmgr.GetManager()
	now := time.Now()
	list := make([]map[string]interface{}, 0)
	for _, c := range mgr.ListCerts() {
		remaining := int64(0)
		if c.ExpiresAt > 0 {
			remaining = (c.ExpiresAt - now.Unix()) / 86400
			if remaining < 0 {
				remaining = 0
			}
		}
		list = append(list, map[string]interface{}{
			"id":             c.Id,
			"domain":         c.PrimaryDomain(),
			"domains":        c.Domains,
			"source":         c.Source,
			"status":         mgr.StatusOf(c, now),
			"expires_at":     c.ExpiresAt,
			"remaining_days": remaining,
		})
	}
	s.Data["json"] = map[string]interface{}{"status": 1, "data": list}
	s.ServeJSON()
}

// Hosts 返回全部域名主机，供证书绑定弹窗使用
func (s *CertController) Hosts() {
	if s.denyIfNotAdminJSON() {
		return
	}
	type hostRow struct {
		Id       int    `json:"id"`
		Host     string `json:"host"`
		Scheme   string `json:"scheme"`
		CertId   int    `json:"cert_id"`
		ClientId int    `json:"client_id"`
		Remark   string `json:"remark"`
	}
	rows := make([]hostRow, 0)
	file.GetDb().JsonDb.Hosts.Range(func(_, v interface{}) bool {
		h, ok := v.(*file.Host)
		if !ok || h == nil {
			return true
		}
		row := hostRow{Id: h.Id, Host: h.Host, Scheme: h.Scheme, CertId: h.CertId}
		if h.Client != nil {
			row.ClientId = h.Client.Id
			row.Remark = h.Client.Remark
		}
		rows = append(rows, row)
		return true
	})
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Host == rows[j].Host {
			return rows[i].Id < rows[j].Id
		}
		return rows[i].Host < rows[j].Host
	})
	s.Data["json"] = map[string]interface{}{"status": 1, "data": rows}
	s.ServeJSON()
}

func parseAutoRenew(v string, def bool) bool {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "on" || v == "yes"
}

// Issue 申请新证书，或对已有证书执行续签（异步，前端轮询列表状态）
func (s *CertController) Issue() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	mgr := certmgr.GetManager()
	id := s.GetIntNoErr("id")
	if id > 0 {
		if _, ok := mgr.GetCert(id); !ok {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": fmt.Sprintf("证书 #%d 不存在", id)}
			s.ServeJSON()
			return
		}
		if err := mgr.StartIssue(id); err != nil {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
			s.ServeJSON()
			return
		}
		s.auditLog("cert.issue", fmt.Sprintf("#%d", id), "手动触发签发/续签")
		s.Data["json"] = map[string]interface{}{"status": 1, "msg": "已开始签发/续签，请稍候…", "id": id}
		s.ServeJSON()
		return
	}

	rawDomains := s.GetString("domains")
	if strings.TrimSpace(rawDomains) == "" {
		rawDomains = s.GetString("domain")
	}
	domains, err := certmgr.NormalizeDomains(rawDomains)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	email := strings.TrimSpace(s.GetString("email"))
	name := strings.TrimSpace(s.GetString("name"))
	autoRenew := parseAutoRenew(s.GetString("auto_renew"), true)
	bindHostId := s.GetIntNoErr("bind_host_id")

	c, err := mgr.CreateCert(domains, email, name, autoRenew, certmgr.SourceACME)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	if bindHostId > 0 {
		if h, err := file.GetDb().GetHostById(bindHostId); err == nil && h != nil {
			h.CertId = c.Id
			file.GetDb().JsonDb.StoreHostToJsonFile()
		}
	}
	if err := mgr.StartIssue(c.Id); err != nil {
		_ = mgr.DeleteCert(c.Id)
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("cert.create", fmt.Sprintf("#%d", c.Id), "申请证书: "+strings.Join(domains, ","))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "已提交申请，正在签发中…", "id": c.Id}
	s.ServeJSON()
}

// Delete 删除证书并解除主机绑定
func (s *CertController) Delete() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	mgr := certmgr.GetManager()
	c, ok := mgr.GetCert(id)
	if !ok {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "证书不存在"}
		s.ServeJSON()
		return
	}
	if mgr.IsIssuing(id) {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "证书正在签发中，请等待完成后再删除"}
		s.ServeJSON()
		return
	}
	changed := false
	file.GetDb().JsonDb.Hosts.Range(func(_, v interface{}) bool {
		h, ok := v.(*file.Host)
		if !ok || h == nil || h.CertId != id {
			return true
		}
		h.CertId = 0
		if h.CertFilePath == c.CertFile {
			h.CertFilePath = ""
		}
		if h.KeyFilePath == c.KeyFile {
			h.KeyFilePath = ""
		}
		changed = true
		return true
	})
	if changed {
		file.GetDb().JsonDb.StoreHostToJsonFile()
	}
	if err := mgr.DeleteCert(id); err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("cert.delete", fmt.Sprintf("#%d", id), "删除证书: "+c.PrimaryDomain())
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "删除成功"}
	s.ServeJSON()
}

// Bind 设置证书绑定的主机列表（host_ids 为空表示全部解绑）
func (s *CertController) Bind() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	mgr := certmgr.GetManager()
	if _, ok := mgr.GetCert(id); !ok {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "证书不存在"}
		s.ServeJSON()
		return
	}
	target := make(map[int]bool)
	for _, part := range strings.Split(s.GetString("host_ids"), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n > 0 {
			target[n] = true
		}
	}
	changes := 0
	file.GetDb().JsonDb.Hosts.Range(func(_, v interface{}) bool {
		h, ok := v.(*file.Host)
		if !ok || h == nil {
			return true
		}
		if target[h.Id] {
			if h.CertId != id {
				h.CertId = id
				changes++
			}
		} else if h.CertId == id {
			h.CertId = 0
			changes++
		}
		return true
	})
	if changes > 0 {
		file.GetDb().JsonDb.StoreHostToJsonFile()
	}
	s.auditLog("cert.bind", fmt.Sprintf("#%d", id), fmt.Sprintf("更新绑定主机（%d 条变化）", changes))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": fmt.Sprintf("绑定已更新（%d 条主机记录变化）", changes)}
	s.ServeJSON()
}

// AutoRenew 切换单张证书的自动续签开关
func (s *CertController) AutoRenew() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	auto := parseAutoRenew(s.GetString("auto_renew"), true)
	if err := certmgr.GetManager().SetAutoRenew(id, auto); err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "已保存自动续期设置"}
	s.ServeJSON()
}

// Upload 手动导入已有证书（PEM 证书链 + 私钥）
func (s *CertController) Upload() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	c, err := certmgr.GetManager().ImportManual(
		strings.TrimSpace(s.GetString("name")),
		s.GetString("cert_pem"),
		s.GetString("key_pem"),
	)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "证书导入成功", "id": c.Id}
	s.ServeJSON()
}

// Settings 读取/保存 ACME 全局设置
func (s *CertController) Settings() {
	if s.denyIfNotAdminJSON() {
		return
	}
	mgr := certmgr.GetManager()
	if s.Ctx.Request.Method != "POST" {
		s.Data["json"] = map[string]interface{}{"status": 1, "data": mgr.GetSettings()}
		s.ServeJSON()
		return
	}
	cur := mgr.GetSettings()
	st := certmgr.Settings{
		Email:                strings.TrimSpace(s.GetString("email")),
		UseStaging:           s.GetBoolNoErr("use_staging"),
		CustomDirectoryURL:   strings.TrimSpace(s.GetString("custom_directory_url")),
		RenewBeforeDays:      s.GetIntNoErr("renew_before_days", cur.RenewBeforeDays),
		CheckIntervalMinutes: s.GetIntNoErr("check_interval_minutes", cur.CheckIntervalMinutes),
		EABKID:               strings.TrimSpace(s.GetString("eab_kid")),
		EABHMACKey:           strings.TrimSpace(s.GetString("eab_hmac_key")),
		DeployDirs:           s.GetString("deploy_dirs"),
		ReloadCmd:            strings.TrimSpace(s.GetString("reload_cmd")),
	}
	saved, err := mgr.SaveSettings(st)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("cert.settings", "acme", "保存 ACME/分发设置")
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "设置已保存", "data": saved}
	s.ServeJSON()
}

// Diagnose 对证书执行一键诊断（文件/私钥匹配、SAN、证书链、DNS、ACME 连通性、HTTP-01、HTTPS 握手、主机绑定）
func (s *CertController) Diagnose() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	mgr := certmgr.GetManager()
	c, ok := mgr.GetCert(id)
	if !ok {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "证书不存在"}
		s.ServeJSON()
		return
	}
	res, err := mgr.Diagnose(id)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	type bindInfo struct {
		Id     int    `json:"id"`
		Host   string `json:"host"`
		Scheme string `json:"scheme"`
	}
	bound := make([]bindInfo, 0)
	file.GetDb().JsonDb.Hosts.Range(func(_, v interface{}) bool {
		h, ok := v.(*file.Host)
		if !ok || h == nil || h.CertId != id {
			return true
		}
		bound = append(bound, bindInfo{Id: h.Id, Host: h.Host, Scheme: h.Scheme})
		return true
	})
	sort.Slice(bound, func(i, j int) bool { return bound[i].Host < bound[j].Host })
	if len(bound) > 0 {
		var mismatch []string
		for _, b := range bound {
			if !certMatchesHost(c.Domains, b.Host) {
				mismatch = append(mismatch, b.Host)
			}
		}
		item := certmgr.DiagItem{
			Key:     "hosts",
			Name:    "绑定主机域名匹配",
			OK:      len(mismatch) == 0,
			Message: fmt.Sprintf("共 %d 台主机绑定了该证书", len(bound)),
		}
		if len(mismatch) > 0 {
			item.Warning = true
			item.Message = fmt.Sprintf("有 %d 台主机域名不在证书 SAN 中", len(mismatch))
			item.Detail = strings.Join(mismatch, ", ")
		}
		res.Items = append(res.Items, item)
	} else {
		res.Items = append(res.Items, certmgr.DiagItem{
			Key:     "hosts",
			Name:    "绑定主机域名匹配",
			OK:      true,
			Warning: true,
			Message: "当前没有主机绑定该证书",
		})
	}
	s.Data["json"] = map[string]interface{}{"status": 1, "data": res}
	s.ServeJSON()
}

func certMatchesHost(domains []string, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == host {
			return true
		}
		if strings.HasPrefix(d, "*.") {
			suffix := d[1:]
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) && !strings.Contains(host[:len(host)-len(suffix)], ".") {
				return true
			}
		}
	}
	return false
}

// UpdateDomains 修改 ACME 证书的域名列表并立即重签
func (s *CertController) UpdateDomains() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	raw := s.GetString("domains")
	domains, err := certmgr.NormalizeDomains(raw)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	mgr := certmgr.GetManager()
	c, err := mgr.UpdateDomains(id, domains)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	if err := mgr.StartIssue(id); err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "域名已保存，但启动重签失败: " + err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("cert.domains", fmt.Sprintf("#%d", id), "修改域名为: "+strings.Join(c.Domains, ","))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "域名已更新，正在重新签发…", "id": id}
	s.ServeJSON()
}

// Rollback 回滚到上一版证书
func (s *CertController) Rollback() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	if err := certmgr.GetManager().Rollback(id); err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("cert.rollback", fmt.Sprintf("#%d", id), "回滚到上一版证书")
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "已回滚到上一版证书（再次点击可切回）"}
	s.ServeJSON()
}

// Deploy 立即执行证书分发（复制到目标目录并执行 reload 命令）
func (s *CertController) Deploy() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	msg, err := certmgr.GetManager().RunDeploy(id)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error(), "detail": msg}
		s.ServeJSON()
		return
	}
	s.auditLog("cert.deploy", fmt.Sprintf("#%d", id), msg)
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": msg}
	s.ServeJSON()
}

// Export 导出加密的证书备份文件（含证书、私钥、ACME 账户与分发设置）
func (s *CertController) Export() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	password := s.GetString("password")
	if len(password) < 6 {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "请设置至少 6 位的导出密码"}
		s.ServeJSON()
		return
	}
	data, err := certmgr.GetManager().ExportEncrypted(password)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("cert.export", "certs", fmt.Sprintf("导出加密备份 %d 字节", len(data)))
	name := "nps-certs-" + time.Now().Format("20060102-150405") + ".npsenc"
	s.Ctx.Output.Header("Content-Type", "application/octet-stream")
	s.Ctx.Output.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	s.Ctx.Output.Header("Content-Length", strconv.Itoa(len(data)))
	s.Ctx.Output.Body(data)
}

// Import 导入加密的证书备份文件
func (s *CertController) Import() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	password := s.GetString("password")
	if password == "" {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "请输入备份文件的解密密码"}
		s.ServeJSON()
		return
	}
	f, _, err := s.Ctx.Request.FormFile("file")
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "请选择备份文件"}
		s.ServeJSON()
		return
	}
	defer f.Close()
	data := make([]byte, 0, 4096)
	buf := make([]byte, 32*1024)
	for {
		n, er := f.Read(buf)
		if n > 0 {
			data = append(data, buf[:n]...)
		}
		if er != nil {
			break
		}
	}
	added, skipped, err := certmgr.GetManager().ImportEncrypted(data, password)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "导入失败: " + err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("cert.import", "certs", fmt.Sprintf("导入证书 %d 张，跳过 %d 张", added, skipped))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": fmt.Sprintf("导入完成：新增 %d 张，跳过 %d 张", added, skipped)}
	s.ServeJSON()
}
