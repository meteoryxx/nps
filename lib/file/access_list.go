package file

import (
	"encoding/json"
	"strings"
)

// AccessEntry 名单条目：值 + 备注
type AccessEntry struct {
	Value  string `json:"value"`  // 条目值（IP 或 MAC）
	Remark string `json:"remark"` // 备注说明
}

// AccessList 名单条目列表。
// 兼容旧格式：早期版本直接存 []string，新版本存 [{"value":"...","remark":"..."}]。
type AccessList []AccessEntry

// UnmarshalJSON 解析名单，同时兼容旧的字符串数组格式
func (l *AccessList) UnmarshalJSON(data []byte) error {
	// 尝试按新格式解析
	var entries []AccessEntry
	if err := json.Unmarshal(data, &entries); err == nil {
		*l = entries
		return nil
	}
	// 回退到旧的字符串数组格式
	var plain []string
	if err := json.Unmarshal(data, &plain); err != nil {
		return err
	}
	entries = make([]AccessEntry, 0, len(plain))
	for _, v := range plain {
		entries = append(entries, AccessEntry{Value: v})
	}
	*l = entries
	return nil
}

// Values 提取所有条目值，用于匹配判断
func (l AccessList) Values() []string {
	if len(l) == 0 {
		return nil
	}
	out := make([]string, 0, len(l))
	for _, e := range l {
		if v := strings.TrimSpace(e.Value); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// RemarkOf 返回指定值的备注
func (l AccessList) RemarkOf(value string) string {
	for _, e := range l {
		if strings.EqualFold(strings.TrimSpace(e.Value), strings.TrimSpace(value)) {
			return e.Remark
		}
	}
	return ""
}
