package common

import (
	"net"
	"strings"
	"sync"
)

// macAddress 缓存客户端本机 MAC 地址，避免重复读取网卡
var (
	macAddress   string
	macAddressMu sync.Once
)

// GetMacAddress 获取本机主网卡 MAC 地址，返回形如 "aa:bb:cc:dd:ee:ff" 的小写格式。
// 如果无法获取则返回空字符串。
//
// 选取策略：
//  1. 优先选择处于 Up 状态且带全局单播地址的物理网卡；
//  2. 其次选择任意带单播地址的网卡；
//  3. 最后退化为第一块状态为 Up 的网卡。
func GetMacAddress() string {
	macAddressMu.Do(func() {
		macAddress = detectMacAddress()
	})
	return macAddress
}

func detectMacAddress() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}

	var fallback string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addr := iface.HardwareAddr.String()
		if addr == "" {
			continue
		}
		// 跳过回环、虚拟网卡等常见的非物理网卡地址
		if isVirtualMac(addr) {
			continue
		}
		// 优先选择有单播 IP 的网卡，通常即为主网卡
		if addrs, err := iface.Addrs(); err == nil && len(addrs) > 0 {
			return addr
		}
		if fallback == "" {
			fallback = addr
		}
	}
	return fallback
}

// isVirtualMac 判断是否为常见虚拟网卡保留的 MAC 地址前缀
func isVirtualMac(addr string) bool {
	prefix := strings.ToLower(addr)
	if len(prefix) < 2 {
		return false
	}
	switch prefix[:2] {
	case "00", "02", "06", "08", "0a", "40", "6c", "7a", "8a", "c0", "d2", "e4", "ee", "f4", "fc":
		// 上述前缀中绝大多数用于虚拟网卡或组播，仍需进一步判断全零/全F
		if prefix == "00:00:00:00:00:00" || prefix == "ff:ff:ff:ff:ff:ff" {
			return true
		}
	}
	return false
}

// NormalizeMac 归一化 MAC 地址为小写冒号分隔格式，无法解析时返回原值的小写形式。
func NormalizeMac(mac string) string {
	mac = strings.TrimSpace(strings.ToLower(mac))
	if mac == "" {
		return ""
	}
	raw := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(mac)
	if len(raw) != 12 {
		return mac
	}
	var sb strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(raw[i : i+2])
	}
	return sb.String()
}

// IsMacInList 判断 MAC 地址是否在白名单中（忽略大小写与分隔符差异）
func IsMacInList(mac string, macList []string) bool {
	mac = NormalizeMac(mac)
	if mac == "" {
		return false
	}
	for _, item := range macList {
		if item == "" {
			continue
		}
		if NormalizeMac(item) == mac {
			return true
		}
	}
	return false
}

// IsValidMac 判断是否为合法的 MAC 地址
func IsValidMac(mac string) bool {
	raw := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(strings.TrimSpace(mac))
	if len(raw) != 12 {
		return false
	}
	for _, c := range raw {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
