package file

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestAccessListCompat(t *testing.T) {
	// 旧格式：字符串数组
	var l1 AccessList
	old := []byte(`["10.0.0.1","10.0.0.2"]`)
	if err := json.Unmarshal(old, &l1); err != nil {
		t.Fatalf("旧格式解析失败: %v", err)
	}
	fmt.Println("旧格式解析:", l1)
	if len(l1) != 2 || l1[0].Value != "10.0.0.1" {
		t.Fatal("旧格式解析结果不对")
	}

	// 新格式：带备注
	var l2 AccessList
	nw := []byte(`[{"value":"10.0.0.1","remark":"办公网"}]`)
	if err := json.Unmarshal(nw, &l2); err != nil {
		t.Fatalf("新格式解析失败: %v", err)
	}
	fmt.Println("新格式解析:", l2)
	if l2[0].Remark != "办公网" {
		t.Fatal("备注丢失")
	}

	// Values 提取
	fmt.Println("Values:", l2.Values())
	fmt.Println("RemarkOf:", l2.RemarkOf("10.0.0.1"))

	// 序列化回去应是新格式
	b, _ := json.Marshal(l1)
	fmt.Println("重新序列化:", string(b))
}
