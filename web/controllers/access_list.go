package controllers

import (
	"encoding/json"
	"strings"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/file"
)

// 名单类型
const (
	AccessTypeIP  = "ip"  // IP 名单
	AccessTypeMac = "mac" // MAC 名单
)

// ParseAccessList 解析名单条目（值 + 备注）。
//
// 支持两种输入：
//  1. 表格 JSON 数组：[["10.0.0.1","备注"], ...]
//  2. 纯文本（每行一条，备注用 # 分隔）："10.0.0.1 # 备注"
//
// 会自动过滤空行、非法格式并按值去重（保留首次出现的备注）。
func ParseAccessList(raw string, accessType string) file.AccessList {
	result := make(file.AccessList, 0)
	seen := make(map[string]bool)

	add := func(value, remark string) {
		value = strings.TrimSpace(value)
		remark = strings.TrimSpace(remark)
		if value == "" {
			return
		}
		if accessType == AccessTypeMac {
			if !common.IsValidMac(value) {
				return
			}
			value = common.NormalizeMac(value)
		} else {
			if !isValidAccessIp(value) {
				return
			}
		}
		if seen[value] {
			return
		}
		seen[value] = true
		result = append(result, file.AccessEntry{Value: value, Remark: remark})
	}

	raw = strings.TrimSpace(raw)
	if raw == "" {
		return result
	}

	// JSON 数组格式：[["值","备注"], ...]
	if strings.HasPrefix(raw, "[") {
		var pairs [][]string
		if err := json.Unmarshal([]byte(raw), &pairs); err == nil {
			for _, p := range pairs {
				if len(p) >= 2 {
					add(p[0], p[1])
				} else if len(p) == 1 {
					add(p[0], "")
				}
			}
			return result
		}
		// 兼容对象格式：[{"value":"...","remark":"..."}]
		var objs []struct {
			Value  string `json:"value"`
			Remark string `json:"remark"`
		}
		if err := json.Unmarshal([]byte(raw), &objs); err == nil {
			for _, o := range objs {
				add(o.Value, o.Remark)
			}
		}
		return result
	}

	// 纯文本格式：每行 "值" 或 "值 # 备注"
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, "\r", ""))
		if line == "" {
			continue
		}
		if idx := strings.Index(line, "#"); idx >= 0 {
			add(line[:idx], line[idx+1:])
		} else {
			add(line, "")
		}
	}
	return result
}

// isValidAccessIp 校验IP是否合法
func isValidAccessIp(ip string) bool {
	if strings.Contains(ip, ":") {
		// IPv6
		return strings.ContainsAny(ip, "0123456789abcdefABCDEF:")
	}
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// AccessListToRows 把名单转换为前端表格所需的行数据
func AccessListToRows(list file.AccessList) []map[string]string {
	rows := make([]map[string]string, 0, len(list))
	for _, e := range list {
		rows = append(rows, map[string]string{
			"value":  e.Value,
			"remark": e.Remark,
		})
	}
	return rows
}
