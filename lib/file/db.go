package file

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"ehang.io/nps/lib/common"
	"ehang.io/nps/lib/crypt"
	"ehang.io/nps/lib/rate"
	"github.com/astaxie/beego/logs"
)

type DbUtils struct {
	JsonDb *JsonDb
}

// 全局配置更新通知回调函数类型
type GlobalConfigUpdateCallback func()

var (
	Db   *DbUtils
	once sync.Once
	// 全局配置更新回调函数列表
	globalConfigCallbacks []GlobalConfigUpdateCallback
	callbackMutex         sync.RWMutex
)

// RegisterGlobalConfigCallback 注册全局配置更新回调函数
func RegisterGlobalConfigCallback(callback GlobalConfigUpdateCallback) {
	callbackMutex.Lock()
	defer callbackMutex.Unlock()
	globalConfigCallbacks = append(globalConfigCallbacks, callback)
}

// notifyGlobalConfigUpdate 通知所有注册的回调函数
func notifyGlobalConfigUpdate() {
	callbackMutex.RLock()
	defer callbackMutex.RUnlock()
	for _, callback := range globalConfigCallbacks {
		if callback != nil {
			callback()
		}
	}
}

// init csv from file
func GetDb() *DbUtils {
	once.Do(func() {
		runPath := common.GetRunPath()
		jsonDb := NewJsonDb(runPath)
		jsonDb.LoadClientFromJsonFile()
		jsonDb.LoadTaskFromJsonFile()
		jsonDb.LoadHostFromJsonFile()
		jsonDb.LoadGlobalFromJsonFile()
		Db = &DbUtils{JsonDb: jsonDb}
		// 隧道级流量时序统计：注入运行目录（懒初始化，首次 AddRecord 时启动后台落盘）
		SetFlowStatRunPath(func() string { return runPath })
	})
	return Db
}

func (s *DbUtils) GetClientList(start, length int, search, sortField, order string, clientId int) ([]*Client, int) {
	all := make([]*Client, 0)
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		if v.NoDisplay {
			return true
		}
		if clientId != 0 && clientId != v.Id {
			return true
		}
		if search != "" && !(v.Id == common.GetIntNoErrByStr(search) || strings.Contains(v.VerifyKey, search) || strings.Contains(v.Remark, search) || strings.Contains(v.Addr, search) || strings.Contains(v.LocalAddr, search)) {
			return true
		}
		all = append(all, v)
		return true
	})
	SortClients(all, sortField, order)
	return paginateClients(all, start, length)
}

func paginateClients(all []*Client, start, length int) ([]*Client, int) {
	cnt := len(all)
	if start < 0 {
		start = 0
	}
	if length <= 0 {
		return []*Client{}, cnt
	}
	if start >= cnt {
		return []*Client{}, cnt
	}
	end := start + length
	if end > cnt {
		end = cnt
	}
	return all[start:end], cnt
}

func (s *DbUtils) GetIdByVerifyKey(vKey string, addr string) (id int, err error) {
	var exist bool
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		if common.Getverifyval(v.VerifyKey) == vKey && v.Status {
			v.Addr = common.GetIpByAddr(addr)
			id = v.Id
			exist = true
			return false
		}
		return true
	})
	if exist {
		return
	}
	return 0, errors.New("not found")
}

func (s *DbUtils) NewTask(t *Tunnel) (err error) {
	s.JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*Tunnel)
		if (v.Mode == "secret" || v.Mode == "p2p") && v.Password == t.Password {
			err = errors.New(fmt.Sprintf("secret mode keys %s must be unique", t.Password))
			return false
		}
		return true
	})
	if err != nil {
		return
	}
	if t.Flow == nil {
		t.Flow = new(Flow)
	}
	taskIdLock.Lock()
	if t.Id == 0 {
		// Same rule as clients: persisted rows use the auto-increment id,
		// temporary rows use their own decreasing id space.
		if t.NoStore {
			t.Id = getTransientTaskId()
		} else {
			t.Id = int(s.JsonDb.GetTaskId())
		}
	}
	s.JsonDb.Tasks.Store(t.Id, t)
	taskIdLock.Unlock()
	s.JsonDb.StoreTasksToJsonFile()
	// 立即持久化 ID 水位：NoStore 隧道不落 tasks.json，若水位不同步写盘，
	// 频繁重启会导致 ID 复用、流量统计等按 ID 关联的历史数据错乱
	s.JsonDb.StoreGlobalToJsonFile()
	return
}

func (s *DbUtils) UpdateTask(t *Tunnel) error {
	s.JsonDb.Tasks.Store(t.Id, t)
	s.JsonDb.StoreTasksToJsonFile()
	return nil
}

func (s *DbUtils) SaveGlobal(t *Glob) error {
	s.JsonDb.Global = t
	s.JsonDb.StoreGlobalToJsonFile()

	// 添加日志记录配置更新
	logs.Info("全局配置已更新 - 黑名单: %v, 白名单: %v", t.BlackIpList, t.WhiteIpList)

	// 通知所有注册的回调函数，配置已更新
	notifyGlobalConfigUpdate()

	return nil
}

// globalUpdateLock 串行化全局配置的读-改-写，避免并发保存互相覆盖（如自动加白与页面保存同时发生）。
var globalUpdateLock sync.Mutex

// UpdateGlobal 在锁保护下基于当前全局配置副本执行 mutate 并持久化，
// 保留未在 mutate 中触碰的字段（服务地址、ID 水位、自动加白开关等）。
func (s *DbUtils) UpdateGlobal(mutate func(g *Glob)) error {
	globalUpdateLock.Lock()
	defer globalUpdateLock.Unlock()
	var next Glob
	if g := s.JsonDb.Global; g != nil {
		next = *g
	}
	// 深拷贝名单切片，避免修改与并发读取共享底层数组
	next.WhiteIpList = append(AccessList(nil), next.WhiteIpList...)
	next.BlackIpList = append(AccessList(nil), next.BlackIpList...)
	next.MacList = append(AccessList(nil), next.MacList...)
	mutate(&next)
	// 合并并发增长中的 ID 水位，防止被旧副本回退
	if t := atomic.LoadInt32(&s.JsonDb.TaskIncreaseId); t > next.TaskIncreaseId {
		next.TaskIncreaseId = t
	}
	if c := atomic.LoadInt32(&s.JsonDb.ClientIncreaseId); c > next.ClientIncreaseId {
		next.ClientIncreaseId = c
	}
	if h := atomic.LoadInt32(&s.JsonDb.HostIncreaseId); h > next.HostIncreaseId {
		next.HostIncreaseId = h
	}
	return s.SaveGlobal(&next)
}

// AddGlobalWhiteIp 将 IP 追加到全局 IP 白名单（已存在或格式非法时跳过），返回是否新增。
func (s *DbUtils) AddGlobalWhiteIp(ip, remark string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" || net.ParseIP(ip) == nil {
		return false
	}
	added := false
	_ = s.UpdateGlobal(func(g *Glob) {
		for _, e := range g.WhiteIpList {
			if strings.EqualFold(strings.TrimSpace(e.Value), ip) {
				return
			}
		}
		g.WhiteIpList = append(g.WhiteIpList, AccessEntry{Value: ip, Remark: remark})
		added = true
	})
	if added {
		logs.Info("全局白名单已自动添加客户端 IP: %s (%s)", ip, remark)
	}
	return added
}

func (s *DbUtils) DelTask(id int) error {
	taskIdLock.Lock()
	s.JsonDb.Tasks.Delete(id)
	if !s.hasPersistedTaskLocked() {
		atomic.StoreInt32(&s.JsonDb.TaskIncreaseId, 0)
	}
	taskIdLock.Unlock()
	s.JsonDb.StoreTasksToJsonFile()
	return nil
}

// hasPersistedTaskLocked reports whether any tunnel would be written to the
// data file. The caller must hold taskIdLock.
func (s *DbUtils) hasPersistedTaskLocked() bool {
	found := false
	s.JsonDb.Tasks.Range(func(key, value interface{}) bool {
		if !value.(*Tunnel).NoStore {
			found = true
			return false
		}
		return true
	})
	return found
}

// md5 password
func (s *DbUtils) GetTaskByMd5Password(p string) (t *Tunnel) {
	s.JsonDb.Tasks.Range(func(key, value interface{}) bool {
		if crypt.Md5(value.(*Tunnel).Password) == p {
			t = value.(*Tunnel)
			return false
		}
		return true
	})
	return
}

func (s *DbUtils) GetTask(id int) (t *Tunnel, err error) {
	if v, ok := s.JsonDb.Tasks.Load(id); ok {
		t = v.(*Tunnel)
		return
	}
	err = errors.New("not found")
	return
}

func (s *DbUtils) DelHost(id int) error {
	hostIdLock.Lock()
	s.JsonDb.Hosts.Delete(id)
	if !s.hasPersistedHostLocked() {
		atomic.StoreInt32(&s.JsonDb.HostIncreaseId, 0)
	}
	hostIdLock.Unlock()
	s.JsonDb.StoreHostToJsonFile()
	return nil
}

// hasPersistedHostLocked reports whether any host would be written to the
// data file. The caller must hold hostIdLock.
func (s *DbUtils) hasPersistedHostLocked() bool {
	found := false
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		if !value.(*Host).NoStore {
			found = true
			return false
		}
		return true
	})
	return found
}

func (s *DbUtils) IsHostExist(h *Host) bool {
	var exist bool
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		// 已停用的记录不参与查重：允许为同一域名保留多条记录，但同一时间只能启用一条（#340）
		if v.Id != h.Id && !v.IsClose && v.Host == h.Host && normalizeHostLocation(h.Location) == normalizeHostLocation(v.Location) && (v.Scheme == "all" || v.Scheme == h.Scheme) {
			exist = true
			return false
		}
		return true
	})
	return exist
}

func normalizeHostLocation(location string) string {
	if location == "" {
		return "/"
	}
	return location
}

func (s *DbUtils) NewHost(t *Host) error {
	if t.Location == "" {
		t.Location = "/"
	}
	if s.IsHostExist(t) {
		return errors.New("host has exist")
	}
	if t.Flow == nil {
		t.Flow = new(Flow)
	}
	hostIdLock.Lock()
	if t.Id == 0 {
		if t.NoStore {
			t.Id = getTransientHostId()
		} else {
			t.Id = int(s.JsonDb.GetHostId())
		}
	}
	s.JsonDb.Hosts.Store(t.Id, t)
	hostIdLock.Unlock()
	s.JsonDb.StoreHostToJsonFile()
	// 与 NewTask 一致：立即持久化 ID 水位，防止频繁重启导致 Host ID 复用
	if s.JsonDb.Global != nil {
		s.JsonDb.StoreGlobalToJsonFile()
	}
	return nil
}

func (s *DbUtils) GetHost(start, length int, id int, search, sortField, order string) ([]*Host, int) {
	all := make([]*Host, 0)
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		if search != "" {
			vkey := ""
			if v.Client != nil {
				vkey = v.Client.VerifyKey
			}
			if !(v.Id == common.GetIntNoErrByStr(search) || strings.Contains(v.Host, search) || strings.Contains(v.Remark, search) || strings.Contains(vkey, search)) {
				return true
			}
		}
		if id != 0 && (v.Client == nil || v.Client.Id != id) {
			return true
		}
		all = append(all, v)
		return true
	})
	SortHosts(all, sortField, order)
	return paginateHosts(all, start, length)
}

func paginateHosts(all []*Host, start, length int) ([]*Host, int) {
	cnt := len(all)
	if start < 0 {
		start = 0
	}
	if length <= 0 {
		return []*Host{}, cnt
	}
	if start >= cnt {
		return []*Host{}, cnt
	}
	end := start + length
	if end > cnt {
		end = cnt
	}
	return all[start:end], cnt
}

func (s *DbUtils) DelClient(id int) error {
	clientIdLock.Lock()
	s.JsonDb.Clients.Delete(id)
	// A database id only moves forward while rows exist. Once the last
	// persisted client is gone the data file is empty, so numbering may
	// safely restart from 1.
	if !s.hasPersistedClientLocked() {
		atomic.StoreInt32(&s.JsonDb.ClientIncreaseId, 0)
	}
	clientIdLock.Unlock()
	s.JsonDb.StoreClientsToJsonFile()
	return nil
}

// hasPersistedClientLocked reports whether any client would be written to the
// data file. NoStore clients use their own negative id space and do not count.
// The caller must hold clientIdLock.
func (s *DbUtils) hasPersistedClientLocked() bool {
	found := false
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		if !value.(*Client).NoStore {
			found = true
			return false
		}
		return true
	})
	return found
}

// transClientId gives NoStore (temporary) clients their own decreasing id space.
// They must not consume the persisted auto-increment id, otherwise every server
// restart or public-vkey connection would leave a gap in the client numbering.
var transClientId int32

func getTransientClientId() int {
	return int(atomic.AddInt32(&transClientId, -1))
}

var transTaskId int32

func getTransientTaskId() int {
	return int(atomic.AddInt32(&transTaskId, -1))
}

var transHostId int32

func getTransientHostId() int {
	return int(atomic.AddInt32(&transHostId, -1))
}

// The allocation locks keep "assign id + store" and "delete + reset counter"
// atomic, so an empty data file can safely restart the ids from 1.
var (
	clientIdLock sync.Mutex
	taskIdLock   sync.Mutex
	hostIdLock   sync.Mutex
)

func (s *DbUtils) NewClient(c *Client) error {
	var isNotSet bool
	if c.WebUserName != "" && !s.VerifyUserName(c.WebUserName, c.Id) {
		return errors.New("web login username duplicate, please reset")
	}
reset:
	if c.VerifyKey == "" || isNotSet {
		isNotSet = true
		c.VerifyKey = crypt.GetVkey()
	}
	if c.RateLimit == 0 {
		c.Rate = rate.NewRate(int64(2 << 23))
	} else if c.Rate == nil {
		c.Rate = rate.NewRate(int64(c.RateLimit * 1024))
	}
	c.Rate.Start()
	if !s.VerifyVkey(c.VerifyKey, c.Id) {
		if isNotSet {
			goto reset
		}
		return errors.New("Vkey duplicate, please reset")
	}
	if c.Flow == nil {
		c.Flow = new(Flow)
	}
	clientIdLock.Lock()
	if c.Id == 0 {
		// Persisted clients keep the auto-increment behaviour of a database id:
		// ids only move forward and are never reused after a deletion.
		if c.NoStore {
			c.Id = getTransientClientId()
		} else {
			c.Id = int(s.JsonDb.GetClientId())
			// 立即持久化 ID 水位，防止频繁重启导致 ID 复用
			s.JsonDb.StoreGlobalToJsonFile()
		}
	}
	s.JsonDb.Clients.Store(c.Id, c)
	clientIdLock.Unlock()
	s.JsonDb.StoreClientsToJsonFile()
	return nil
}

func (s *DbUtils) VerifyVkey(vkey string, id int) (res bool) {
	res = true
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		if v.VerifyKey == vkey && v.Id != id {
			res = false
			return false
		}
		return true
	})
	return res
}

func (s *DbUtils) VerifyUserName(username string, id int) (res bool) {
	res = true
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		if v.WebUserName == username && v.Id != id {
			res = false
			return false
		}
		return true
	})
	return res
}

func (s *DbUtils) UpdateClient(t *Client) error {
	s.JsonDb.Clients.Store(t.Id, t)
	if t.RateLimit == 0 {
		t.Rate = rate.NewRate(int64(2 << 23))
		t.Rate.Start()
	}
	return nil
}

func (s *DbUtils) IsPubClient(id int) bool {
	client, err := s.GetClient(id)
	if err == nil {
		return client.NoDisplay
	}
	return false
}

func (s *DbUtils) GetClient(id int) (c *Client, err error) {
	if v, ok := s.JsonDb.Clients.Load(id); ok {
		c = v.(*Client)
		return
	}
	err = errors.New("未找到客户端")
	return
}

func (s *DbUtils) GetGlobal() (c *Glob) {
	return s.JsonDb.Global
}

func (s *DbUtils) GetClientIdByVkey(vkey string) (id int, err error) {
	var exist bool
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		if crypt.Md5(v.VerifyKey) == vkey {
			exist = true
			id = v.Id
			return false
		}
		return true
	})
	if exist {
		return
	}
	err = errors.New("未找到客户端")
	return
}

func (s *DbUtils) GetHostById(id int) (h *Host, err error) {
	if v, ok := s.JsonDb.Hosts.Load(id); ok {
		h = v.(*Host)
		return
	}
	err = errors.New("The host could not be parsed")
	return
}

// get key by host from x
func (s *DbUtils) GetInfoByHost(host string, r *http.Request) (h *Host, err error) {
	var hosts []*Host
	//Handling Ported Access
	host = common.GetIpByAddr(host)
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		if v.IsClose {
			return true
		}
		//Remove http(s) http(s)://a.proxy.com
		//*.proxy.com *.a.proxy.com  Do some pan-parsing
		if v.Scheme != "all" && v.Scheme != r.URL.Scheme {
			return true
		}
		tmpHost := v.Host
		if strings.Contains(tmpHost, "*") {
			tmpHost = strings.Replace(tmpHost, "*", "", -1)
			if strings.Contains(host, tmpHost) {
				hosts = append(hosts, v)
			}
		} else if v.Host == host {
			hosts = append(hosts, v)
		}
		return true
	})

	for _, v := range hosts {
		//If not set, default matches all
		if v.Location == "" {
			v.Location = "/"
		}
		if strings.Index(r.RequestURI, v.Location) == 0 {
			if h == nil || (len(v.Location) > len(h.Location)) {
				h = v
			}
		}
	}
	if h != nil {
		return
	}
	err = errors.New("The host could not be parsed")
	return
}
