package file

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ehang.io/nps/lib/common"
)

func newTestDb(t *testing.T) *JsonDb {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "conf"), 0755); err != nil {
		t.Fatal(err)
	}
	db := NewJsonDb(dir)
	// loadSyncMapFromFile 在文件不存在时会 panic，先建空文件
	for _, p := range []string{db.TaskFilePath, db.HostFilePath, db.ClientFilePath, db.GlobalFilePath} {
		if err := os.WriteFile(p, nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func writeRecords(t *testing.T, path string, records ...interface{}) {
	t.Helper()
	var sb strings.Builder
	for _, r := range records {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteString("\n" + common.CONN_DATA_SEQ)
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestNewLocalhostClientFields(t *testing.T) {
	c := NewLocalhostClient()
	if c.Id != common.LOCALHOST_CLIENT_ID {
		t.Fatalf("Id = %d, want %d", c.Id, common.LOCALHOST_CLIENT_ID)
	}
	if !c.NoStore || !c.Status || !c.IsConnect {
		t.Fatalf("unexpected flags: NoStore=%v Status=%v IsConnect=%v", c.NoStore, c.Status, c.IsConnect)
	}
	if c.Rate != nil {
		t.Fatalf("Rate must be nil for connection safety")
	}
	if c.Cnf == nil || c.Flow == nil {
		t.Fatalf("Cnf/Flow must be non-nil")
	}
}

func TestLoadTaskWithLocalhostClient(t *testing.T) {
	db := newTestDb(t)
	writeRecords(t, db.ClientFilePath, &Client{Id: 2, VerifyKey: "vk2", Status: true, Cnf: new(Config), Flow: new(Flow)})
	localTask := &Tunnel{
		Id:     5,
		Port:   19099,
		Mode:   "tcp",
		Status: true,
		Client: &Client{Id: common.LOCALHOST_CLIENT_ID},
		Target: &Target{TargetStr: "127.0.0.1:22", LocalProxy: true},
	}
	localTask2 := &Tunnel{
		Id:     6,
		Port:   19100,
		Mode:   "tcp",
		Status: true,
		Client: &Client{Id: common.LOCALHOST_CLIENT_ID},
		Target: &Target{TargetStr: "127.0.0.1:23", LocalProxy: true},
	}
	normalTask := &Tunnel{
		Id:     8,
		Port:   9996,
		Mode:   "tcp",
		Status: true,
		Client: &Client{Id: 2},
		Target: &Target{TargetStr: "127.0.0.1:80"},
	}
	writeRecords(t, db.TaskFilePath, localTask, localTask2, normalTask)

	db.LoadClientFromJsonFile()
	db.LoadTaskFromJsonFile()

	var c1, c2 *Client
	if v, ok := db.Tasks.Load(5); !ok {
		t.Fatal("localhost task 5 was dropped on load")
	} else {
		task := v.(*Tunnel)
		if task.Client == nil || task.Client.Id != common.LOCALHOST_CLIENT_ID {
			t.Fatalf("task 5 client = %+v, want localhost(-1)", task.Client)
		}
		if task.Client.Rate != nil {
			t.Fatal("restored localhost client Rate must be nil")
		}
		if task.Client.Cnf == nil || task.Client.Flow == nil {
			t.Fatal("restored localhost client Cnf/Flow must be non-nil")
		}
		if task.Target == nil || !task.Target.LocalProxy {
			t.Fatal("task 5 Target.LocalProxy must be preserved")
		}
		if task.Flow == nil {
			t.Fatal("task 5 Flow must be non-nil after load")
		}
		c1 = task.Client
	}
	if v, ok := db.Tasks.Load(6); !ok {
		t.Fatal("localhost task 6 was dropped on load")
	} else {
		c2 = v.(*Tunnel).Client
	}
	if c1 == c2 {
		t.Fatal("each localhost record should get its own virtual client instance")
	}
	if v, ok := db.Tasks.Load(8); !ok {
		t.Fatal("normal task 8 was dropped on load")
	} else if v.(*Tunnel).Client == nil || v.(*Tunnel).Client.Id != 2 {
		t.Fatalf("normal task 8 client = %+v, want id 2", v.(*Tunnel).Client)
	}
	if db.TaskIncreaseId < 8 {
		t.Fatalf("TaskIncreaseId = %d, want >= 8", db.TaskIncreaseId)
	}
}

func TestLoadHostWithLocalhostClient(t *testing.T) {
	db := newTestDb(t)
	writeRecords(t, db.ClientFilePath, &Client{Id: 2, VerifyKey: "vk2", Status: true, Cnf: new(Config), Flow: new(Flow)})
	localHost := &Host{
		Id:     3,
		Host:   "local.example.com",
		Scheme: "all",
		Client: &Client{Id: common.LOCALHOST_CLIENT_ID},
		Target: &Target{TargetStr: "127.0.0.1:8080", LocalProxy: true},
	}
	normalHost := &Host{
		Id:     4,
		Host:   "remote.example.com",
		Scheme: "http",
		Client: &Client{Id: 2},
		Target: &Target{TargetStr: "10.0.0.8:80"},
	}
	writeRecords(t, db.HostFilePath, localHost, normalHost)

	db.LoadClientFromJsonFile()
	db.LoadHostFromJsonFile()

	if v, ok := db.Hosts.Load(3); !ok {
		t.Fatal("localhost host 3 was dropped on load")
	} else {
		h := v.(*Host)
		if h.Client == nil || h.Client.Id != common.LOCALHOST_CLIENT_ID {
			t.Fatalf("host 3 client = %+v, want localhost(-1)", h.Client)
		}
		if h.Client.Rate != nil || h.Client.Cnf == nil || h.Client.Flow == nil {
			t.Fatal("restored localhost client fields are wrong")
		}
		if h.Target == nil || !h.Target.LocalProxy {
			t.Fatal("host 3 Target.LocalProxy must be preserved")
		}
		if h.Flow == nil {
			t.Fatal("host 3 Flow must be non-nil after load")
		}
	}
	if v, ok := db.Hosts.Load(4); !ok {
		t.Fatal("normal host 4 was dropped on load")
	} else if v.(*Host).Client == nil || v.(*Host).Client.Id != 2 {
		t.Fatalf("normal host 4 client = %+v, want id 2", v.(*Host).Client)
	}
	if db.HostIncreaseId < 4 {
		t.Fatalf("HostIncreaseId = %d, want >= 4", db.HostIncreaseId)
	}
}

func TestLoadTaskSurvivesRewrite(t *testing.T) {
	db := newTestDb(t)
	writeRecords(t, db.ClientFilePath, &Client{Id: 2, VerifyKey: "vk2", Status: true, Cnf: new(Config), Flow: new(Flow)})
	writeRecords(t, db.TaskFilePath, &Tunnel{
		Id:     5,
		Port:   19099,
		Mode:   "tcp",
		Status: true,
		Client: &Client{Id: common.LOCALHOST_CLIENT_ID},
		Target: &Target{TargetStr: "127.0.0.1:22", LocalProxy: true},
	})
	writeRecords(t, db.HostFilePath, &Host{
		Id:     3,
		Host:   "local.example.com",
		Scheme: "all",
		Client: &Client{Id: common.LOCALHOST_CLIENT_ID},
		Target: &Target{TargetStr: "127.0.0.1:8080", LocalProxy: true},
	})

	db.LoadClientFromJsonFile()
	db.LoadTaskFromJsonFile()
	db.LoadHostFromJsonFile()

	// 模拟 flowSession 定时全量重写
	db.StoreTasksToJsonFile()
	db.StoreHostToJsonFile()

	// 重写后的文件必须仍含本机记录，且可被新实例再次加载
	rawTasks, err := os.ReadFile(db.TaskFilePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawTasks), "\"Id\":-1") {
		t.Fatalf("tasks.json lost localhost client after rewrite: %s", string(rawTasks))
	}
	rawHosts, err := os.ReadFile(db.HostFilePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawHosts), "\"Id\":-1") {
		t.Fatalf("hosts.json lost localhost client after rewrite: %s", string(rawHosts))
	}

	db2 := NewJsonDb(db.RunPath)
	db2.LoadClientFromJsonFile()
	db2.LoadTaskFromJsonFile()
	db2.LoadHostFromJsonFile()

	v, ok := db2.Tasks.Load(5)
	if !ok {
		t.Fatal("localhost task 5 missing after rewrite + reload")
	}
	task := v.(*Tunnel)
	if task.Client == nil || task.Client.Id != common.LOCALHOST_CLIENT_ID || !task.Target.LocalProxy {
		t.Fatalf("localhost task 5 corrupted after rewrite + reload: %+v", task)
	}
	if _, ok := db2.Hosts.Load(3); !ok {
		t.Fatal("localhost host 3 missing after rewrite + reload")
	}
}

func TestLoadSkipsMissingClientWithoutPanic(t *testing.T) {
	db := newTestDb(t)
	writeRecords(t, db.TaskFilePath,
		&Tunnel{Id: 20, Port: 20001, Mode: "tcp", Client: nil, Target: &Target{TargetStr: "127.0.0.1:1"}},
		&Tunnel{Id: 21, Port: 20002, Mode: "tcp", Client: &Client{Id: 999}, Target: &Target{TargetStr: "127.0.0.1:2"}},
	)
	writeRecords(t, db.HostFilePath,
		&Host{Id: 30, Host: "a.example.com", Client: nil, Target: &Target{TargetStr: "127.0.0.1:1"}},
		&Host{Id: 31, Host: "b.example.com", Client: &Client{Id: 999}, Target: &Target{TargetStr: "127.0.0.1:2"}},
	)

	db.LoadTaskFromJsonFile()
	db.LoadHostFromJsonFile()

	taskCount := 0
	db.Tasks.Range(func(_, _ interface{}) bool { taskCount++; return true })
	if taskCount != 0 {
		t.Fatalf("expected orphan tasks to be skipped, got %d", taskCount)
	}
	hostCount := 0
	db.Hosts.Range(func(_, _ interface{}) bool { hostCount++; return true })
	if hostCount != 0 {
		t.Fatalf("expected orphan hosts to be skipped, got %d", hostCount)
	}
	// 被跳过的记录也要推进 ID 水位，避免后续新建撞号
	if db.TaskIncreaseId < 21 {
		t.Fatalf("TaskIncreaseId = %d, want >= 21", db.TaskIncreaseId)
	}
	if db.HostIncreaseId < 31 {
		t.Fatalf("HostIncreaseId = %d, want >= 31", db.HostIncreaseId)
	}
}
