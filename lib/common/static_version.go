package common

import (
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// 静态资源缓存版本管理
//
// 背景：web 静态文件（languages.xml、language.js 等）历史上用人工维护的
// 日期串作为 ?v= 缓存击穿参数（如 ?v=20261103）。这依赖「谁改文件谁记得改版本号」，
// 一旦漏改，浏览器就会继续使用旧缓存，导致前端出现
// `Missing language string "xxx"` 这类「语言 key 在代码里存在但页面读不到」的问题。
//
// 方案：改为按文件内容的哈希自动生成版本号。文件内容一变，版本号必变，
// 浏览器缓存自动失效；内容不变则版本号稳定，仍能正常命中缓存。

var (
	staticVersionCache   sync.Map // map[string]string
	staticVersionMtimeMu sync.Mutex
)

// StaticVersion 返回静态资源的缓存版本号（内容哈希，取前 12 位十六进制）。
// filePath 为相对 web 根目录的路径，例如 "page/languages.xml"。
// 文件不存在或读取失败时返回空字符串，调用方应退化为不带 ?v= 参数。
func StaticVersion(webRoot string, filePath string) string {
	if webRoot == "" || filePath == "" {
		return ""
	}
	fullPath := filepath.Join(webRoot, filePath)

	if v, ok := staticVersionCache.Load(fullPath); ok {
		return v.(string)
	}

	// 计算前先上锁，避免并发场景下重复读盘
	staticVersionMtimeMu.Lock()
	defer staticVersionMtimeMu.Unlock()

	// 双重检查：可能在上锁等待期间已被其他协程算好
	if v, ok := staticVersionCache.Load(fullPath); ok {
		return v.(string)
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	version := hex.EncodeToString(h.Sum(nil))[:12]
	staticVersionCache.Store(fullPath, version)
	return version
}

// StaticVersionWithMtime 在 StaticVersion 的基础上叠加文件修改时间的短哈希，
// 用于「内容相同但需要强制刷新」的场景。正常情况仍以内容哈希为准。
func StaticVersionWithMtime(webRoot string, filePath string) string {
	base := StaticVersion(webRoot, filePath)
	if base == "" {
		return ""
	}
	info, err := os.Stat(filepath.Join(webRoot, filePath))
	if err != nil {
		return base
	}
	return base + "-" + strconv.FormatInt(info.ModTime().Unix(), 36)
}
