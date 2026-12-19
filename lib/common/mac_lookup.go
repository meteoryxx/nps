package common

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// macLookupCache ARP反查结果缓存
var (
	macLookupCache   = make(map[string]macCacheEntry)
	macLookupCacheMu sync.RWMutex
)

type macCacheEntry struct {
	mac       string
	fetchedAt time.Time
}

// macCacheTTL 缓存有效期，ARP表在同网段内相对稳定
const macCacheTTL = 5 * time.Minute

// LookupMacByIP 通过IP反查MAC地址。
//
// 实现原理：读取操作系统的邻居表（Linux 的 /proc/net/arp 或 ip neigh，
// Windows 的 arp -a，macOS 的 arp -n）。
//
// 返回值说明：
//   - mac 非空：反查成功
//   - mac 为空且 err 为 nil：查不到（跨网段、经过路由、或该条目已失效）
//   - err 非 nil：读取邻居表失败
//
// 注意：只能反查同一二层网络内的设备。经过路由器/NAT 的连接，
// 邻居表中只有网关的MAC，而非真实来源主机的MAC。
func LookupMacByIP(ip string) (string, error) {
	if ip == "" {
		return "", nil
	}
	// 已经是MAC的输入直接返回
	if IsValidMac(ip) {
		return NormalizeMac(ip), nil
	}
	// 回环地址没有对应的MAC
	if ip == "127.0.0.1" || ip == "::1" {
		return "", nil
	}
	// 缓存命中
	macLookupCacheMu.RLock()
	entry, ok := macLookupCache[ip]
	macLookupCacheMu.RUnlock()
	if ok && time.Since(entry.fetchedAt) < macCacheTTL {
		return entry.mac, nil
	}

	mac, err := readNeighborTable(ip)
	if err != nil {
		return "", err
	}
	macLookupCacheMu.Lock()
	macLookupCache[ip] = macCacheEntry{mac: mac, fetchedAt: time.Now()}
	// 简单的容量控制，避免无限增长
	if len(macLookupCache) > 4096 {
		for k, v := range macLookupCache {
			if time.Since(v.fetchedAt) > macCacheTTL {
				delete(macLookupCache, k)
			}
		}
	}
	macLookupCacheMu.Unlock()
	return mac, nil
}

// readNeighborTable 从操作系统邻居表中查找指定IP对应的MAC
func readNeighborTable(ip string) (string, error) {
	switch runtime.GOOS {
	case "linux":
		return lookupLinux(ip)
	case "windows":
		return lookupWindows(ip)
	case "darwin":
		return lookupDarwin(ip)
	default:
		return "", nil
	}
}

// lookupLinux 解析 /proc/net/arp
func lookupLinux(ip string) (string, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		// 某些精简环境没有 /proc/net/arp，回退到 ip 命令
		return lookupLinuxByIpCmd(ip)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// 跳过表头
	if scanner.Scan() {
		_ = scanner.Text()
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		// IP address | HW type | Flags | HW address | Mask | Device
		if len(fields) < 4 {
			continue
		}
		if fields[0] != ip {
			continue
		}
		// Flags 为 0x0 表示条目无效
		if fields[2] == "0x0" {
			continue
		}
		mac := NormalizeMac(fields[3])
		if mac != "" && IsValidMac(mac) {
			return mac, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", nil
}

// lookupLinuxByIpCmd 使用 ip neigh 命令作为 /proc/net/arp 不可用时的回退方案
func lookupLinuxByIpCmd(ip string) (string, error) {
	out, err := exec.Command("ip", "neigh", "show").Output()
	if err != nil {
		return "", nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if fields[0] != ip {
			continue
		}
		for _, f := range fields {
			if strings.Contains(f, "lladdr") {
				continue
			}
			if IsValidMac(f) {
				return NormalizeMac(f), nil
			}
		}
		// 形如 "aa:bb:cc:dd:ee:ff dev eth0"
		if IsValidMac(fields[4]) {
			return NormalizeMac(fields[4]), nil
		}
	}
	return "", nil
}

// lookupWindows 使用 arp -a 查询
func lookupWindows(ip string) (string, error) {
	out, err := exec.Command("arp", "-a", ip).Output()
	if err != nil {
		return "", nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, ip) {
			continue
		}
		fields := strings.Fields(line)
		for _, f := range fields {
			if IsValidMac(f) {
				return NormalizeMac(f), nil
			}
		}
	}
	return "", nil
}

// lookupDarwin 使用 arp -n 查询
func lookupDarwin(ip string) (string, error) {
	out, err := exec.Command("arp", "-n", ip).Output()
	if err != nil {
		return "", nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, ip) {
			continue
		}
		fields := strings.Fields(line)
		for _, f := range fields {
			if IsValidMac(f) {
				return NormalizeMac(f), nil
			}
		}
	}
	return "", nil
}

// ClearMacLookupCache 清空MAC反查缓存
func ClearMacLookupCache() {
	macLookupCacheMu.Lock()
	macLookupCache = make(map[string]macCacheEntry)
	macLookupCacheMu.Unlock()
}
