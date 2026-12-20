package stats

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"ehang.io/nps/lib/common"
	"github.com/astaxie/beego/logs"
)

// Record 是一次域名代理请求的统计输入。
type Record struct {
	HostId     int
	Host       string
	IP         string
	Status     int
	ReqBytes   int64
	RespBytes  int64
	DurationMs int64
}

// HostStats 是单个域名主机的累计访问统计。
type HostStats struct {
	HostId          int              `json:"host_id"`
	Host            string           `json:"host"`
	Requests        int64            `json:"requests"`
	Status2xx       int64            `json:"status_2xx"`
	Status3xx       int64            `json:"status_3xx"`
	Status4xx       int64            `json:"status_4xx"`
	Status5xx       int64            `json:"status_5xx"`
	ReqBytes        int64            `json:"req_bytes"`
	RespBytes       int64            `json:"resp_bytes"`
	TotalDurationMs int64            `json:"total_duration_ms"`
	LastSeen        int64            `json:"last_seen"`
	IPs             map[string]int64 `json:"ips,omitempty"`
	Minutes         map[int64]int64  `json:"minutes,omitempty"`
}

// IPCount 是来源 IP 计数。
type IPCount struct {
	IP    string `json:"ip"`
	Count int64  `json:"count"`
}

// HostView 是返回给页面的统计视图。
type HostView struct {
	HostId   int       `json:"host_id"`
	Host     string    `json:"host"`
	Requests int64     `json:"requests"`
	Status2xx int64    `json:"status_2xx"`
	Status3xx int64    `json:"status_3xx"`
	Status4xx int64    `json:"status_4xx"`
	Status5xx int64    `json:"status_5xx"`
	ReqBytes  int64    `json:"req_bytes"`
	RespBytes int64    `json:"resp_bytes"`
	AvgMs     int64    `json:"avg_ms"`
	LastSeen  int64    `json:"last_seen"`
	TopIPs    []IPCount `json:"top_ips"`
	Series    []int64  `json:"series"`
}

type persisted struct {
	Hosts []*HostStats `json:"hosts"`
}

// Manager 维护域名访问统计并定期落盘。
type Manager struct {
	mu      sync.Mutex
	path    string
	hosts   map[int]*HostStats
	dirty   bool
	stopCh  chan struct{}
	stopOnce sync.Once
	wg      sync.WaitGroup
}

var (
	once     sync.Once
	instance *Manager
)

// GetManager 返回进程级访问统计管理器。
func GetManager() *Manager {
	once.Do(func() {
		instance = NewManager(common.GetRunPath())
	})
	return instance
}

// NewManager 在 runPath/conf/access_stats.json 上创建统计管理器。
func NewManager(runPath string) *Manager {
	m := &Manager{
		path:   filepath.Join(runPath, "conf", "access_stats.json"),
		hosts:  make(map[int]*HostStats),
		stopCh: make(chan struct{}),
	}
	m.load()
	m.wg.Add(1)
	go m.flushLoop()
	return m
}

// Stop 停止后台落盘协程（主要用于测试）。
func (m *Manager) Stop() {
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.wg.Wait()
}

func (m *Manager) load() {
	b, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil {
		logs.Warn("stats: 解析 %s 失败: %v", m.path, err)
		return
	}
	cutoff := time.Now().Unix()/60*60 - 180*60
	for _, h := range p.Hosts {
		if h == nil {
			continue
		}
		if h.IPs == nil {
			h.IPs = make(map[string]int64)
		}
		if h.Minutes == nil {
			h.Minutes = make(map[int64]int64)
		}
		for k := range h.Minutes {
			if k < cutoff {
				delete(h.Minutes, k)
			}
		}
		m.hosts[h.HostId] = h
	}
}

func (m *Manager) flushLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			m.flush()
			return
		case <-ticker.C:
			m.flush()
		}
	}
}

func (m *Manager) flush() {
	m.mu.Lock()
	if !m.dirty {
		m.mu.Unlock()
		return
	}
	list := make([]*HostStats, 0, len(m.hosts))
	for _, h := range m.hosts {
		list = append(list, h)
	}
	m.dirty = false
	m.mu.Unlock()
	b, err := json.Marshal(persisted{Hosts: list})
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0755); err != nil {
		return
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return
	}
	if err := os.Rename(tmp, m.path); err != nil {
		_ = os.Remove(tmp)
	}
}

// Record 记录一次请求（并发安全）。
func (m *Manager) Record(r Record) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	hs, ok := m.hosts[r.HostId]
	if !ok {
		hs = &HostStats{HostId: r.HostId, IPs: make(map[string]int64), Minutes: make(map[int64]int64)}
		m.hosts[r.HostId] = hs
	}
	if r.Host != "" {
		hs.Host = r.Host
	}
	hs.Requests++
	switch {
	case r.Status >= 500:
		hs.Status5xx++
	case r.Status >= 400:
		hs.Status4xx++
	case r.Status >= 300:
		hs.Status3xx++
	case r.Status >= 200:
		hs.Status2xx++
	}
	if r.ReqBytes > 0 {
		hs.ReqBytes += r.ReqBytes
	}
	if r.RespBytes > 0 {
		hs.RespBytes += r.RespBytes
	}
	if r.DurationMs > 0 {
		hs.TotalDurationMs += r.DurationMs
	}
	hs.LastSeen = now.Unix()
	if r.IP != "" {
		if _, exists := hs.IPs[r.IP]; exists || len(hs.IPs) < 200 {
			hs.IPs[r.IP]++
		}
	}
	if hs.Minutes == nil {
		hs.Minutes = make(map[int64]int64)
	}
	minute := now.Unix() / 60 * 60
	hs.Minutes[minute]++
	if len(hs.Minutes) > 240 {
		cutoff := minute - 180*60
		for k := range hs.Minutes {
			if k < cutoff {
				delete(hs.Minutes, k)
			}
		}
	}
	m.dirty = true
}

// Snapshot 返回按请求数降序排列的统计视图。
func (m *Manager) Snapshot() []HostView {
	m.mu.Lock()
	defer m.mu.Unlock()
	nowMin := time.Now().Unix() / 60 * 60
	out := make([]HostView, 0, len(m.hosts))
	for _, hs := range m.hosts {
		v := HostView{
			HostId:    hs.HostId,
			Host:      hs.Host,
			Requests:  hs.Requests,
			Status2xx: hs.Status2xx,
			Status3xx: hs.Status3xx,
			Status4xx: hs.Status4xx,
			Status5xx: hs.Status5xx,
			ReqBytes:  hs.ReqBytes,
			RespBytes: hs.RespBytes,
			LastSeen:  hs.LastSeen,
		}
		if hs.Requests > 0 {
			v.AvgMs = hs.TotalDurationMs / hs.Requests
		}
		ips := make([]IPCount, 0, len(hs.IPs))
		for ip, c := range hs.IPs {
			ips = append(ips, IPCount{IP: ip, Count: c})
		}
		sort.Slice(ips, func(i, j int) bool {
			if ips[i].Count == ips[j].Count {
				return ips[i].IP < ips[j].IP
			}
			return ips[i].Count > ips[j].Count
		})
		if len(ips) > 5 {
			ips = ips[:5]
		}
		v.TopIPs = ips
		series := make([]int64, 60)
		for i := 0; i < 60; i++ {
			min := nowMin - int64(59-i)*60
			series[i] = hs.Minutes[min]
		}
		v.Series = series
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Requests == out[j].Requests {
			return out[i].Host < out[j].Host
		}
		return out[i].Requests > out[j].Requests
	})
	return out
}

// Totals 返回全部主机的汇总数据。
func (m *Manager) Totals() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := map[string]int64{}
	for _, hs := range m.hosts {
		t["requests"] += hs.Requests
		t["req_bytes"] += hs.ReqBytes
		t["resp_bytes"] += hs.RespBytes
		t["s2xx"] += hs.Status2xx
		t["s3xx"] += hs.Status3xx
		t["s4xx"] += hs.Status4xx
		t["s5xx"] += hs.Status5xx
		t["hosts"]++
	}
	return t
}

// Reset 清空所有统计数据（用于页面的清空操作）。
func (m *Manager) Reset() {
	m.mu.Lock()
	m.hosts = make(map[int]*HostStats)
	m.dirty = true
	m.mu.Unlock()
	m.flush()
}
