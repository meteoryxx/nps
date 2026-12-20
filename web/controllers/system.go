package controllers

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"ehang.io/nps/lib/apitoken"
	"ehang.io/nps/lib/audit"
	"ehang.io/nps/lib/certmgr"
	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
	"ehang.io/nps/lib/notify"
	"ehang.io/nps/lib/version"
	"github.com/astaxie/beego"
)

var serverStartTime = time.Now()

func nowUnix() int64 { return time.Now().Unix() }

// SystemController 系统运维：一键体检、配置备份/恢复、API Token 管理、操作审计
type SystemController struct {
	BaseController
}

func (s *SystemController) confDir() string {
	return filepath.Join(common.GetRunPath(), "conf")
}

// Index 渲染系统运维页面
func (s *SystemController) Index() {
	if !s.IsAdmin() {
		s.Redirect(beego.AppConfig.String("web_base_url")+"/index/index", 302)
		return
	}
	s.Data["menu"] = "system"
	s.SetInfo("system")
	s.display("system/index")
}

func portOpen(port string) bool {
	port = strings.TrimSpace(port)
	if port == "" || port == "0" {
		return false
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 800*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func dirStats(dir string) (files int, size int64) {
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		files++
		size += info.Size()
		return nil
	})
	return
}

// Diag 一键体检：端口监听、运行数据、证书状态、通知状态、配置目录
func (s *SystemController) Diag() {
	if s.denyIfNotAdminJSON() {
		return
	}
	type check struct {
		Name    string `json:"name"`
		OK      bool   `json:"ok"`
		Warning bool   `json:"warning,omitempty"`
		Message string `json:"message"`
		Detail  string `json:"detail,omitempty"`
	}
	checks := make([]check, 0, 16)
	add := func(name string, ok, warn bool, msg, detail string) {
		checks = append(checks, check{Name: name, OK: ok, Warning: warn, Message: msg, Detail: detail})
	}

	// 1. 版本与运行时长
	up := time.Since(serverStartTime)
	add("程序版本", true, false, "nps "+version.VERSION, fmt.Sprintf("Go %s / %s %s，本次运行已持续 %s",
		runtime.Version(), runtime.GOOS, runtime.GOARCH, up.Truncate(time.Second).String()))

	// 2. 关键端口监听
	ports := []struct {
		Key  string
		Name string
	}{
		{"web_port", "Web 管理端口"},
		{"bridge_port", "桥接端口"},
		{"http_proxy_port", "HTTP 代理端口"},
		{"https_proxy_port", "HTTPS 代理端口"},
		{"tls_bridge_port", "TLS 桥接端口"},
	}
	openList := make([]string, 0)
	closedList := make([]string, 0)
	for _, p := range ports {
		port := strings.TrimSpace(beego.AppConfig.String(p.Key))
		if port == "" || port == "0" {
			continue
		}
		if portOpen(port) {
			openList = append(openList, fmt.Sprintf("%s(%s):%s", p.Name, p.Key, port))
		} else {
			closedList = append(closedList, fmt.Sprintf("%s(%s):%s", p.Name, p.Key, port))
		}
	}
	if len(closedList) == 0 {
		add("端口监听", true, false, fmt.Sprintf("%d 个已配置端口均在监听", len(openList)), strings.Join(openList, "；"))
	} else {
		add("端口监听", false, false, fmt.Sprintf("%d 个端口未监听", len(closedList)), "未监听: "+strings.Join(closedList, "；")+"；已监听: "+strings.Join(openList, "；"))
	}

	// 3. 客户端在线情况
	online, total := 0, 0
	file.GetDb().JsonDb.Clients.Range(func(_, v interface{}) bool {
		if c, ok := v.(*file.Client); ok && c != nil {
			total++
			if c.IsConnect {
				online++
			}
		}
		return true
	})
	add("客户端连接", true, online == 0 && total > 0, fmt.Sprintf("在线 %d / 共 %d", online, total), "")

	// 4. 主机与隧道数量
	add("代理配置", true, false, fmt.Sprintf("域名主机 %d 条，隧道 %d 条",
		common.GeSynctMapLen(file.GetDb().JsonDb.Hosts), common.GeSynctMapLen(file.GetDb().JsonDb.Tasks)), "")

	// 5. 证书状态
	certs := certmgr.GetManager().ListCerts()
	now := time.Now()
	expiring, expired, failed := 0, 0, 0
	for _, c := range certs {
		switch certmgr.GetManager().StatusOf(c, now) {
		case "expiring":
			expiring++
		case "expired":
			expired++
		case "error":
			failed++
		}
	}
	if len(certs) == 0 {
		add("HTTPS 证书", true, true, "尚未托管证书（可在证书管理中申请免费证书）", "")
	} else if expired > 0 || failed > 0 {
		add("HTTPS 证书", false, false, fmt.Sprintf("共 %d 张：已过期 %d，异常 %d，即将过期 %d", len(certs), expired, failed, expiring), "")
	} else if expiring > 0 {
		add("HTTPS 证书", true, true, fmt.Sprintf("共 %d 张：即将过期 %d", len(certs), expiring), "")
	} else {
		add("HTTPS 证书", true, false, fmt.Sprintf("共 %d 张，全部有效", len(certs)), "")
	}

	// 6. 消息提醒
	ncfg := notify.GetManager().GetConfig()
	if ncfg.Enabled && (strings.TrimSpace(ncfg.PushPlusToken) != "" || len(ncfg.Webhooks) > 0) {
		add("消息提醒", true, false, "已启用（PushPlus/Webhook 已配置）", "")
	} else {
		add("消息提醒", true, true, "未启用或未配置渠道（PushPlus / Webhook）", "")
	}

	// 7. 配置目录
	confDir := s.confDir()
	filesCnt, size := dirStats(confDir)
	auditSize := int64(0)
	if st, err := os.Stat(filepath.Join(confDir, "audit.log")); err == nil {
		auditSize = st.Size()
	}
	add("配置目录", true, size > 50*1024*1024, fmt.Sprintf("%s：%d 个文件，%.1f KB", confDir, filesCnt, float64(size)/1024),
		fmt.Sprintf("审计日志 %.1f KB", float64(auditSize)/1024))

	// 8. 内存与协程
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	add("运行资源", true, false, fmt.Sprintf("goroutine %d，堆内存 %.1f MB，GC 次数 %d", runtime.NumGoroutine(), float64(ms.HeapAlloc)/1024/1024, ms.NumGC), "")

	okCnt, warnCnt := 0, 0
	for _, c := range checks {
		if c.OK && !c.Warning {
			okCnt++
		} else if c.Warning {
			warnCnt++
		}
	}
	s.Data["json"] = map[string]interface{}{
		"status": 1,
		"data": map[string]interface{}{
			"checks":  checks,
			"ok":      okCnt,
			"warning": warnCnt,
			"failed":  len(checks) - okCnt - warnCnt,
			"version": version.VERSION,
			"now":     nowUnix(),
		},
	}
	s.ServeJSON()
}

func zipDir(dir string) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	base := filepath.Clean(dir)
	err := filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(base, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		// 跳过备份目录自身，避免嵌套膨胀
		if strings.HasPrefix(rel, "backups/") {
			return nil
		}
		w, err := zw.Create(rel)
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	})
	if err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Backup 打包下载 conf 目录（配置、数据、证书、通知与 Token 配置）
func (s *SystemController) Backup() {
	if s.denyIfNotAdminJSON() {
		return
	}
	data, err := zipDir(s.confDir())
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "打包失败: " + err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("system.backup", "conf", fmt.Sprintf("备份配置 %d 字节", len(data)))
	name := "nps-conf-backup-" + time.Now().Format("20060102-150405") + ".zip"
	s.Ctx.Output.Header("Content-Type", "application/zip")
	s.Ctx.Output.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	s.Ctx.Output.Header("Content-Length", strconv.Itoa(len(data)))
	s.Ctx.Output.Body(data)
}

// validJsonContent 校验配置文件内容：允许空文件、单个 JSON 文档，或 nps 数据文件使用的按行 JSON（JSON Lines）。
func validJsonContent(content []byte) bool {
	trim := bytes.TrimSpace(content)
	if len(trim) == 0 || json.Valid(trim) {
		return true
	}
	seq := []byte(common.CONN_DATA_SEQ)
	for _, line := range bytes.Split(trim, []byte("\n")) {
		line = bytes.TrimSpace(line)
		line = bytes.TrimPrefix(line, seq)
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if !json.Valid(line) {
			return false
		}
	}
	return true
}

type restoreEntry struct {
	name string
	data []byte
}

// Restore 上传备份 zip 恢复 conf 目录（校验路径与 JSON，恢复前自动备份当前配置）
func (s *SystemController) Restore() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	f, _, err := s.Ctx.Request.FormFile("file")
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "请选择备份 zip 文件"}
		s.ServeJSON()
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64*1024*1024))
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "读取上传文件失败: " + err.Error()}
		s.ServeJSON()
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "不是有效的 zip 文件: " + err.Error()}
		s.ServeJSON()
		return
	}
	confDir := s.confDir()
	entries := make([]restoreEntry, 0, len(zr.File))
	hasConf := false
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		name := strings.ReplaceAll(zf.Name, "\\", "/")
		name = strings.TrimPrefix(name, "./")
		name = strings.TrimPrefix(name, "conf/")
		name = strings.TrimPrefix(name, "/")
		if name == "" || strings.Contains(name, "..") || strings.Contains(name, ":") || path.IsAbs(name) {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "备份文件包含非法路径: " + zf.Name}
			s.ServeJSON()
			return
		}
		clean := path.Clean(name)
		if clean == "." || strings.HasPrefix(clean, "../") {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "备份文件包含非法路径: " + zf.Name}
			s.ServeJSON()
			return
		}
		target := filepath.Join(confDir, filepath.FromSlash(clean))
		if rel, err := filepath.Rel(confDir, target); err != nil || strings.HasPrefix(rel, "..") {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "备份文件包含非法路径: " + zf.Name}
			s.ServeJSON()
			return
		}
		rc, err := zf.Open()
		if err != nil {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "读取压缩条目失败: " + err.Error()}
			s.ServeJSON()
			return
		}
		content, err := io.ReadAll(io.LimitReader(rc, 32*1024*1024))
		_ = rc.Close()
		if err != nil {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "读取压缩条目失败: " + err.Error()}
			s.ServeJSON()
			return
		}
		if strings.HasSuffix(strings.ToLower(clean), ".json") && !validJsonContent(content) {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "配置文件不是合法 JSON: " + clean}
			s.ServeJSON()
			return
		}
		if clean == "nps.conf" {
			hasConf = true
		}
		entries = append(entries, restoreEntry{name: clean, data: content})
	}
	if !hasConf {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "备份文件缺少 nps.conf，无法恢复"}
		s.ServeJSON()
		return
	}
	// 恢复前自动备份当前配置到 runPath/backups
	backupDir := filepath.Join(common.GetRunPath(), "backups")
	_ = os.MkdirAll(backupDir, 0755)
	backupPath := filepath.Join(backupDir, "conf-backup-"+time.Now().Format("20060102-150405")+".zip")
	backupNote := ""
	if cur, err := zipDir(confDir); err == nil {
		if werr := os.WriteFile(backupPath, cur, 0644); werr == nil {
			backupNote = backupPath
		}
	}
	if backupNote == "" {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": "恢复前自动备份当前配置失败，已中止恢复"}
		s.ServeJSON()
		return
	}
	now := time.Now().Unix()
	for _, e := range entries {
		target := filepath.Join(confDir, filepath.FromSlash(e.name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "创建目录失败: " + err.Error(), "backup": backupNote}
			s.ServeJSON()
			return
		}
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, e.data, 0644); err != nil {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "写入失败: " + err.Error(), "backup": backupNote}
			s.ServeJSON()
			return
		}
		_ = os.Chtimes(tmp, time.Unix(now, 0), time.Unix(now, 0))
		if err := os.Rename(tmp, target); err != nil {
			_ = os.Remove(tmp)
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": "替换文件失败: " + err.Error(), "backup": backupNote}
			s.ServeJSON()
			return
		}
	}
	s.auditLog("system.restore", "conf", fmt.Sprintf("从备份恢复 %d 个文件（自动备份: %s）", len(entries), backupNote))
	s.Data["json"] = map[string]interface{}{
		"status": 1,
		"msg":    fmt.Sprintf("已恢复 %d 个文件，请重启 nps 使配置生效（当前配置已备份到 %s）", len(entries), backupNote),
		"backup": backupNote,
		"count":  len(entries),
	}
	s.ServeJSON()
}

// TokenList 列出 API Token（不返回明文）
func (s *SystemController) TokenList() {
	if s.denyIfNotAdminJSON() {
		return
	}
	list := apitoken.GetManager().List()
	sort.Slice(list, func(i, j int) bool { return list[i].Id < list[j].Id })
	s.Data["json"] = map[string]interface{}{"status": 1, "data": list}
	s.ServeJSON()
}

// tokenExpireAt 解析到期时间：优先 expire_at（Unix 秒），其次 expire_days（相对天数）；都为空表示永不过期。
func (s *SystemController) tokenExpireAt() (int64, error) {
	if raw := strings.TrimSpace(s.GetString("expire_at")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return 0, errors.New("到期时间格式错误（需要 Unix 秒）")
		}
		return v, nil
	}
	if raw := strings.TrimSpace(s.GetString("expire_days")); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 0 {
			return 0, errors.New("有效期天数格式错误")
		}
		if days == 0 {
			return 0, nil
		}
		return time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix(), nil
	}
	return 0, nil
}

// TokenCreate 创建 API Token，明文仅返回一次；可设置权限范围、到期时间与来源 IP 白名单
func (s *SystemController) TokenCreate() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	expireAt, err := s.tokenExpireAt()
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	opts := apitoken.Options{
		Name:        strings.TrimSpace(s.GetString("name")),
		Scope:       strings.TrimSpace(s.GetString("scope")),
		ExpireAt:    expireAt,
		IPWhitelist: s.GetString("ip_whitelist"),
	}
	view, plain, err := apitoken.GetManager().Create(opts)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("token.create", fmt.Sprintf("#%d", view.Id), fmt.Sprintf("创建 API Token: %s（权限 %s）", view.Name, view.Scope))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "创建成功，请立即保存令牌明文（仅显示一次）", "data": view, "token": plain}
	s.ServeJSON()
}

// TokenUpdate 修改 API Token（未传的字段保持不变）
func (s *SystemController) TokenUpdate() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	var opts apitoken.UpdateOptions
	if s.formProvided("name") {
		v := s.GetString("name")
		opts.Name = &v
	}
	if s.formProvided("scope") {
		v := s.GetString("scope")
		opts.Scope = &v
	}
	if s.formProvided("expire_at") || s.formProvided("expire_days") {
		expireAt, err := s.tokenExpireAt()
		if err != nil {
			s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
			s.ServeJSON()
			return
		}
		opts.ExpireAt = &expireAt
	}
	if s.formProvided("ip_whitelist") {
		v := s.GetString("ip_whitelist")
		opts.IPWhitelist = &v
	}
	view, err := apitoken.GetManager().Update(id, opts)
	if err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("token.update", fmt.Sprintf("#%d", view.Id), fmt.Sprintf("修改 API Token: %s（权限 %s）", view.Name, view.Scope))
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "已保存", "data": view}
	s.ServeJSON()
}

// TokenDelete 删除 API Token
func (s *SystemController) TokenDelete() {
	if s.denyIfNotAdminJSON() || !s.requirePost() {
		return
	}
	id := s.GetIntNoErr("id")
	if err := apitoken.GetManager().Delete(id); err != nil {
		s.Data["json"] = map[string]interface{}{"status": 0, "msg": err.Error()}
		s.ServeJSON()
		return
	}
	s.auditLog("token.delete", fmt.Sprintf("#%d", id), "删除 API Token")
	s.Data["json"] = map[string]interface{}{"status": 1, "msg": "已删除"}
	s.ServeJSON()
}

// Audit 返回操作审计日志（最新在前）
func (s *SystemController) Audit() {
	if s.denyIfNotAdminJSON() {
		return
	}
	limit := s.GetIntNoErr("limit", 200)
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	list := audit.GetLogger().List(limit)
	s.Data["json"] = map[string]interface{}{"status": 1, "data": list}
	s.ServeJSON()
}
