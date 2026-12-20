package file

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateGlobalPreservesFieldsAndAddGlobalWhiteIp(t *testing.T) {
	db := &DbUtils{JsonDb: newTestDb(t)}
	if err := db.UpdateGlobal(func(g *Glob) {
		g.GlobalPassword = "pwd"
		g.ServerUrl = "https://example.com"
		g.WhiteIpList = AccessList{{Value: "10.0.0.1", Remark: "office"}}
		g.AutoWhitelistClientIP = true
		g.TaskIncreaseId = 7
	}); err != nil {
		t.Fatal(err)
	}
	if !db.AddGlobalWhiteIp("192.168.1.10", "客户端#1 自动加入") {
		t.Fatal("expected new ip to be added")
	}
	if db.AddGlobalWhiteIp("192.168.1.10", "dup") {
		t.Fatal("duplicate ip should be skipped")
	}
	if db.AddGlobalWhiteIp("not-an-ip", "x") {
		t.Fatal("invalid ip should be rejected")
	}
	g := db.GetGlobal()
	if g.GlobalPassword != "pwd" || g.ServerUrl != "https://example.com" || !g.AutoWhitelistClientIP || g.TaskIncreaseId != 7 {
		t.Fatalf("fields lost after update: %+v", g)
	}
	vals := g.WhiteIpList.Values()
	if len(vals) != 2 || vals[0] != "10.0.0.1" || vals[1] != "192.168.1.10" {
		t.Fatalf("unexpected white list: %+v", vals)
	}
	if g.WhiteIpList.RemarkOf("192.168.1.10") != "客户端#1 自动加入" {
		t.Fatalf("remark missing: %+v", g.WhiteIpList)
	}

	// 持久化到 global.json 且包含新字段
	b, err := os.ReadFile(db.JsonDb.GlobalFilePath)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk map[string]interface{}
	if err := json.Unmarshal(b, &onDisk); err != nil {
		t.Fatal(err)
	}
	if onDisk["auto_whitelist_client_ip"] != true || onDisk["server_url"] != "https://example.com" {
		t.Fatalf("unexpected persisted global json: %s", b)
	}

	// 模拟服务重启后重新加载
	loaded := NewJsonDb(filepath.Dir(filepath.Dir(db.JsonDb.GlobalFilePath)))
	loaded.LoadGlobalFromJsonFile()
	if loaded.Global == nil || !loaded.Global.AutoWhitelistClientIP || loaded.Global.ServerUrl != "https://example.com" {
		t.Fatalf("reload lost fields: %+v", loaded.Global)
	}
	if len(loaded.Global.WhiteIpList) != 2 {
		t.Fatalf("reload lost white list: %+v", loaded.Global.WhiteIpList)
	}
}
