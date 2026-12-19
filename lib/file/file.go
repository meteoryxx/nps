package file

import (
	"encoding/json"
	"errors"
	"github.com/astaxie/beego/logs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/rate"
)

func NewJsonDb(runPath string) *JsonDb {
	return &JsonDb{
		RunPath:        runPath,
		TaskFilePath:   filepath.Join(runPath, "conf", "tasks.json"),
		HostFilePath:   filepath.Join(runPath, "conf", "hosts.json"),
		ClientFilePath: filepath.Join(runPath, "conf", "clients.json"),
		GlobalFilePath: filepath.Join(runPath, "conf", "global.json"),
	}
}

type JsonDb struct {
	Tasks            sync.Map
	Hosts            sync.Map
	HostsTmp         sync.Map
	Clients          sync.Map
	Global           *Glob
	RunPath          string
	ClientIncreaseId int32  //client increased id
	TaskIncreaseId   int32  //task increased id
	HostIncreaseId   int32  //host increased id
	TaskFilePath     string //task file path
	HostFilePath     string //host file path
	ClientFilePath   string //client file path
	GlobalFilePath   string //global file path
}

func (s *JsonDb) LoadTaskFromJsonFile() {
	loadSyncMapFromFile(s.TaskFilePath, func(v string) {
		post := new(Tunnel)
		if json.Unmarshal([]byte(v), &post) != nil {
			return
		}
		// 先推进 ID 水位：即使该记录因客户端缺失被跳过，后续新建任务也不能撞号
		if post.Id > int(s.TaskIncreaseId) {
			s.TaskIncreaseId = int32(post.Id)
		}
		if post.Flow == nil {
			post.Flow = new(Flow)
		}
		if post.Target == nil {
			post.Target = &Target{}
		}
		client, err := s.resolveStoredClient(post.Client)
		if err != nil {
			logs.Warn("skip task %d: %v", post.Id, err)
			return
		}
		post.Client = client
		s.Tasks.Store(post.Id, post)
	})
}

func (s *JsonDb) LoadClientFromJsonFile() {
	loadSyncMapFromFile(s.ClientFilePath, func(v string) {
		post := new(Client)
		if json.Unmarshal([]byte(v), &post) != nil {
			return
		}
		if post.RateLimit > 0 {
			post.Rate = rate.NewRate(int64(post.RateLimit * 1024))
		} else {
			post.Rate = rate.NewRate(int64(2 << 23))
		}
		post.Rate.Start()
		post.NowConn = 0
		s.Clients.Store(post.Id, post)
		if post.Id > int(s.ClientIncreaseId) {
			s.ClientIncreaseId = int32(post.Id)
		}
	})
}

func (s *JsonDb) LoadHostFromJsonFile() {
	loadSyncMapFromFile(s.HostFilePath, func(v string) {
		post := new(Host)
		if json.Unmarshal([]byte(v), &post) != nil {
			return
		}
		// 先推进 ID 水位：即使该记录因客户端缺失被跳过，后续新建域名记录也不能撞号
		if post.Id > int(s.HostIncreaseId) {
			s.HostIncreaseId = int32(post.Id)
		}
		if post.Flow == nil {
			post.Flow = new(Flow)
		}
		if post.Target == nil {
			post.Target = &Target{}
		}
		client, err := s.resolveStoredClient(post.Client)
		if err != nil {
			logs.Warn("skip host %d: %v", post.Id, err)
			return
		}
		post.Client = client
		s.Hosts.Store(post.Id, post)
	})
}

func (s *JsonDb) LoadGlobalFromJsonFile() {
	loadSyncMapFromFileWithSingleJson(s.GlobalFilePath, func(v string) {
		post := new(Glob)
		if json.Unmarshal([]byte(v), &post) != nil {
			return
		}
		s.Global = post
		// 从 global.json 恢复 ID 计数器水位（防 NoStore 对象重启后 ID 漂移）
		s.RestoreIdsFromGlobal()
	})
}

func (s *JsonDb) GetClient(id int) (c *Client, err error) {
	if v, ok := s.Clients.Load(id); ok {
		c = v.(*Client)
		return
	}
	err = errors.New("未找到客户端")
	return
}

// resolveStoredClient 解析 Tunnel/Host 内嵌的 Client。
// 本机客户端（Id=-1）永远不会出现在 Clients 映射里（它只在内存中虚拟构造），
// 因此返回一个新的虚拟本机客户端；其余客户端仍按原逻辑查表。
func (s *JsonDb) resolveStoredClient(c *Client) (*Client, error) {
	if c == nil {
		return nil, errors.New("missing client")
	}
	if c.Id == common.LOCALHOST_CLIENT_ID {
		return NewLocalhostClient(), nil
	}
	return s.GetClient(c.Id)
}

var hostLock sync.Mutex

func (s *JsonDb) StoreHostToJsonFile() {
	hostLock.Lock()
	storeSyncMapToFile(s.Hosts, s.HostFilePath)
	hostLock.Unlock()
}

var taskLock sync.Mutex

func (s *JsonDb) StoreTasksToJsonFile() {
	taskLock.Lock()
	storeSyncMapToFile(s.Tasks, s.TaskFilePath)
	taskLock.Unlock()
}

var clientLock sync.Mutex

func (s *JsonDb) StoreClientsToJsonFile() {
	clientLock.Lock()
	storeSyncMapToFile(s.Clients, s.ClientFilePath)
	clientLock.Unlock()
}

var globalLock sync.Mutex

func (s *JsonDb) StoreGlobalToJsonFile() {
	globalLock.Lock()
	storeGlobalToFile(s.Global, s.GlobalFilePath)
	globalLock.Unlock()
}

func (s *JsonDb) GetClientId() int32 {
	id := atomic.AddInt32(&s.ClientIncreaseId, 1)
	s.syncIdToGlobal()
	return id
}

func (s *JsonDb) GetTaskId() int32 {
	id := atomic.AddInt32(&s.TaskIncreaseId, 1)
	s.syncIdToGlobal()
	return id
}

func (s *JsonDb) GetHostId() int32 {
	id := atomic.AddInt32(&s.HostIncreaseId, 1)
	s.syncIdToGlobal()
	return id
}

// syncIdToGlobal 将 ID 计数器镜像到 Global（随 global.json 持久化）。
// NoStore 隧道等临时对象不落 tasks.json，计数器若只从 tasks.json 恢复，
// 重启后会分配重复 ID，导致流量统计等按 ID 关联的历史数据错乱。
func (s *JsonDb) syncIdToGlobal() {
	if s.Global == nil {
		return
	}
	// Global 的读写由 globalLock 保护；此处用原子读避免高频加锁
	if t := atomic.LoadInt32(&s.TaskIncreaseId); t > s.Global.TaskIncreaseId {
		s.Global.TaskIncreaseId = t
	}
	if c := atomic.LoadInt32(&s.ClientIncreaseId); c > s.Global.ClientIncreaseId {
		s.Global.ClientIncreaseId = c
	}
	if h := atomic.LoadInt32(&s.HostIncreaseId); h > s.Global.HostIncreaseId {
		s.Global.HostIncreaseId = h
	}
}

// RestoreIdsFromGlobal 启动时从 global.json 恢复计数器水位（取两者较大值，防回退）
func (s *JsonDb) RestoreIdsFromGlobal() {
	if s.Global == nil {
		return
	}
	if s.Global.TaskIncreaseId > s.TaskIncreaseId {
		s.TaskIncreaseId = s.Global.TaskIncreaseId
	}
	if s.Global.ClientIncreaseId > s.ClientIncreaseId {
		s.ClientIncreaseId = s.Global.ClientIncreaseId
	}
	if s.Global.HostIncreaseId > s.HostIncreaseId {
		s.HostIncreaseId = s.Global.HostIncreaseId
	}
}

func loadSyncMapFromFile(filePath string, f func(value string)) {
	b, err := common.ReadAllFromFile(filePath)
	if err != nil {
		panic(err)
	}
	for _, v := range strings.Split(string(b), "\n"+common.CONN_DATA_SEQ) {
		f(v)
	}
}

func loadSyncMapFromFileWithSingleJson(filePath string, f func(value string)) {
	if !common.FileExists(filePath) {
		return
	}

	b, err := common.ReadAllFromFile(filePath)
	if err != nil {
		panic(err)
	}

	f(string(b))
}

func storeSyncMapToFile(m sync.Map, filePath string) {
	file, err := os.Create(filePath + ".tmp")
	// first create a temporary file to store
	if err != nil {
		logs.Error("store to file: create tmp file error: %v", err)
		return
	}
	defer func() {
		file.Close()
		os.Remove(filePath + ".tmp")
	}()
	var writeErr bool
	m.Range(func(key, value interface{}) bool {
		var b []byte
		var err error
		switch value.(type) {
		case *Tunnel:
			obj := value.(*Tunnel)
			if obj.NoStore {
				return true
			}
			b, err = json.Marshal(obj)
		case *Host:
			obj := value.(*Host)
			if obj.NoStore {
				return true
			}
			b, err = json.Marshal(obj)
		case *Client:
			obj := value.(*Client)
			if obj.NoStore {
				return true
			}
			b, err = json.Marshal(obj)
		default:
			return true
		}
		if err != nil {
			return true
		}
		_, err = file.Write(b)
		if err != nil {
			logs.Error("store to file: write error: %v", err)
			writeErr = true
			return false
		}
		_, err = file.Write([]byte("\n" + common.CONN_DATA_SEQ))
		if err != nil {
			logs.Error("store to file: write separator error: %v", err)
			writeErr = true
			return false
		}
		return true
	})
	if writeErr {
		return
	}
	_ = file.Sync()
	_ = file.Close()
	err = os.Rename(filePath+".tmp", filePath)
	if err != nil {
		logs.Error(err, "store to file err, data will lost")
	}
}

func storeGlobalToFile(m *Glob, filePath string) {
	file, err := os.Create(filePath + ".tmp")
	// first create a temporary file to store
	if err != nil {
		logs.Error("store global to file: create tmp file error: %v", err)
		return
	}
	defer func() {
		file.Close()
		os.Remove(filePath + ".tmp")
	}()

	var b []byte
	b, err = json.Marshal(m)
	if err != nil {
		logs.Error("store global to file: marshal error: %v", err)
		return
	}
	_, err = file.Write(b)
	if err != nil {
		logs.Error("store global to file: write error: %v", err)
		return
	}
	_ = file.Sync()
	_ = file.Close()
	err = os.Rename(filePath+".tmp", filePath)
	if err != nil {
		logs.Error(err, "store to file err, data will lost")
	}
}
