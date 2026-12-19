package file

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/astaxie/beego/logs"
)

// ==================== 隧道级流量时序统计 ====================
// 设计目标：
//   - 按隧道 ID + 小时桶聚合流量，可查任意隧道的周/月流量图
//   - 空间可控：每行约 60 字节，单隧道 90 天 ≈ 130KB 上限；启动与定期自动裁剪
//   - 内存中仅保存当前小时桶（增量），历史数据直接追加落盘，避免常驻大内存
//
// 存储格式（JSON Lines，每行一条，便于追加与裁剪）：
//   {"id":3,"h":1730620800,"in":123456,"out":654321}
//   id=隧道ID  h=小时桶起始Unix秒  in/out=该小时内出口/入口字节增量

const (
	flowStatKeepDays = 90            // 保留天数，超过自动裁剪
	flowStatFile     = "flowstat.jsonl"
	flowFlushEvery   = 5 * time.Minute // 内存增量落盘间隔
)

// FlowStatRecord 单条流量记录（一个隧道一个小时的增量）
type FlowStatRecord struct {
	Id  int   `json:"id"`
	H   int64 `json:"h"` // 小时桶起始 Unix 秒（UTC，整点）
	In  int64 `json:"in"`
	Out int64 `json:"out"`
}

// tunnelFlowAccum 内存中当前小时的增量累加器
type tunnelFlowAccum struct {
	in   int64
	out  int64
	hour int64
}

// FlowStatManager 流量统计管理器（全局单例）
type FlowStatManager struct {
	mu       sync.Mutex
	accum    map[int]*tunnelFlowAccum // 隧道ID -> 当前小时增量
	filePath string
	lastHour int64 // 上次落盘时的小时桶，用于检测跨小时
	stop     chan struct{}
	once     sync.Once
}

var flowStatMgr *FlowStatManager

// GetFlowStatManager 返回全局流量统计管理器（首次调用时初始化并启动后台落盘）
func GetFlowStatManager() *FlowStatManager {
	if flowStatMgr == nil {
		flowStatMgr = &FlowStatManager{
			accum:    make(map[int]*tunnelFlowAccum),
			filePath: filepath.Join(flowStatRunPath(), flowStatFile),
			stop:     make(chan struct{}),
		}
		flowStatMgr.startFlusher()
	}
	// 运行目录可能在管理器创建后才注入（初始化顺序竞态），每次校正路径
	if flowStatRunPathFn != nil {
		p := filepath.Join(flowStatRunPathFn(), flowStatFile)
		flowStatMgr.mu.Lock()
		if flowStatMgr.filePath != p {
			flowStatMgr.filePath = p
			logs.Info("flowstat storage path resolved: %s", p)
		}
		flowStatMgr.mu.Unlock()
	}
	return flowStatMgr
}

var flowStatRunPathFn func() string

// SetFlowStatRunPath 注入运行目录（由外部在启动时调用，避免循环依赖）
func SetFlowStatRunPath(fn func() string) {
	flowStatRunPathFn = fn
	if flowStatMgr != nil {
		flowStatMgr.mu.Lock()
		flowStatMgr.filePath = filepath.Join(fn(), flowStatFile)
		flowStatMgr.mu.Unlock()
	}
}

func flowStatRunPath() string {
	if flowStatRunPathFn != nil {
		return flowStatRunPathFn()
	}
	return "."
}

// currentHour 当前小时桶（UTC 整点）
func currentHour() int64 {
	return time.Now().UTC().Unix() / 3600 * 3600
}

// AddRecord 累加某隧道的流量增量（热路径：仅内存加锁累加，无 IO）
func (m *FlowStatManager) AddRecord(taskId int, in, out int64) {
	if taskId <= 0 || (in <= 0 && out <= 0) {
		return
	}
	h := currentHour()
	m.mu.Lock()
	a, ok := m.accum[taskId]
	if !ok || a.hour != h {
		// 跨小时：旧桶的剩余增量立即落盘，再开新桶
		if ok && (a.in > 0 || a.out > 0) {
			m.appendRecord(FlowStatRecord{Id: taskId, H: a.hour, In: a.in, Out: a.out})
			lastFlushed.Lock()
			delete(lastFlushed.m, taskId)
			lastFlushed.Unlock()
		}
		a = &tunnelFlowAccum{hour: h}
		m.accum[taskId] = a
	}
	a.in += in
	a.out += out
	m.mu.Unlock()
}

// resolvePath 实时解析存储路径（每次写/读时调用，彻底规避初始化顺序问题）
// 注意：runPath 可能是相对路径（如 "."），必须与 conf/ 下其他文件一致放入 conf 子目录
func (m *FlowStatManager) resolvePath() string {
	if flowStatRunPathFn != nil {
		return filepath.Join(flowStatRunPathFn(), "conf", flowStatFile)
	}
	return m.filePath
}

// appendRecord 追加一条记录到文件（追加写，O(1)）
func (m *FlowStatManager) appendRecord(rec FlowStatRecord) {
	if rec.In <= 0 && rec.Out <= 0 {
		return
	}
	f, err := os.OpenFile(m.resolvePath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
}

// startFlusher 启动后台定时器：定期把内存增量落盘（防掉电丢失超过5分钟数据）
func (m *FlowStatManager) startFlusher() {
	m.once.Do(func() {
		go func() {
			ticker := time.NewTicker(flowFlushEvery)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					m.mu.Lock()
					h := currentHour()
					for id, a := range m.accum {
						if a.in > 0 || a.out > 0 {
							// 同小时内：追加当前累计（幂等由查询端按小时聚合，见下）
							// 为避免同小时重复累计，只在跨小时时落盘旧桶；
							// 定时落盘改为快照去重：记录已落盘值，追加的是增量
							m.appendDelta(id, a, h)
						}
					}
					m.mu.Unlock()
					m.maybePrune()
				case <-m.stop:
					return
				}
			}
		}()
	})
}

// 已落盘快照：id -> 上次落盘的累计值，用于计算增量
var lastFlushed = struct {
	sync.Mutex
	m map[int]*tunnelFlowAccum
}{m: make(map[int]*tunnelFlowAccum)}

// appendDelta 追加自上次落盘以来的增量（同小时内多次落盘，查询端按小时桶累加仍正确）
func (m *FlowStatManager) appendDelta(taskId int, a *tunnelFlowAccum, hour int64) {
	lastFlushed.Lock()
	lf, ok := lastFlushed.m[taskId]
	if !ok || lf.hour != hour {
		lf = &tunnelFlowAccum{hour: hour}
		lastFlushed.m[taskId] = lf
	}
	dIn := a.in - lf.in
	dOut := a.out - lf.out
	if dIn > 0 || dOut > 0 {
		m.appendRecord(FlowStatRecord{Id: taskId, H: hour, In: dIn, Out: dOut})
		lf.in = a.in
		lf.out = a.out
	}
	lastFlushed.Unlock()
}

// maybePrune 定期裁剪：每天检查一次，删除超过保留期的记录
func (m *FlowStatManager) maybePrune() {
	// 每天第一次落盘时裁剪
	now := time.Now().Unix()
	if now/86400 == m.lastPruneDay() {
		return
	}
	m.setLastPruneDay(now / 86400)
	m.Prune()
}

var lastPruneDayVal int64
var lastPruneMu sync.Mutex

func (m *FlowStatManager) lastPruneDay() int64 {
	lastPruneMu.Lock()
	defer lastPruneMu.Unlock()
	return lastPruneDayVal
}

func (m *FlowStatManager) setLastPruneDay(d int64) {
	lastPruneMu.Lock()
	lastPruneDayVal = d
	lastPruneMu.Unlock()
}

// Prune 裁剪超过保留期的记录（重写文件，仅在裁剪日触发，代价可接受）
func (m *FlowStatManager) Prune() error {
	cutoff := time.Now().UTC().AddDate(0, 0, -flowStatKeepDays).Unix() / 3600 * 3600
	path := m.resolvePath()

	in, err := os.Open(path)
	if err != nil {
		return err // 文件不存在则无需裁剪
	}
	defer in.Close()

	tmpPath := path + ".tmp"
	out, err := os.Create(tmpPath)
	if err != nil {
		return err
	}
	defer out.Close()

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec FlowStatRecord
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec.H < cutoff {
			continue
		}
		if _, err := out.WriteString(line + "\n"); err != nil {
			return err
		}
	}
	_ = out.Sync()
	_ = out.Close()
	_ = in.Close()
	return os.Rename(tmpPath, path)
}

// ==================== 查询接口 ====================

// FlowRange 查询结果：按时间桶聚合后的流量序列
type FlowRange struct {
	TaskId int              `json:"task_id"`
	Bucket int64            `json:"bucket_sec"` // 每个点覆盖的秒数
	Points []FlowStatRecord `json:"points"`     // 按时间升序
	Total  FlowStatRecord   `json:"total"`      // 区间合计
}

// TotalsByTask 批量查询各隧道自 since 以来的流量合计（供列表页直接展示，一次读文件）
// 返回 taskId -> (in, out)
func (m *FlowStatManager) TotalsByTask(since time.Time) map[int][2]int64 {
	path := m.resolvePath()
	m.mu.Lock()
	pending := make(map[int]*tunnelFlowAccum, len(m.accum))
	for id, a := range m.accum {
		pending[id] = &tunnelFlowAccum{in: a.in, out: a.out, hour: a.hour}
	}
	m.mu.Unlock()

	res := make(map[int][2]int64)
	sinceU := since.Unix()
	add := func(id int, ts, in, out int64) {
		if ts < sinceU {
			return
		}
		v := res[id]
		v[0] += in
		v[1] += out
		res[id] = v
	}
	if f, err := os.Open(path); err == nil {
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			var rec FlowStatRecord
			if json.Unmarshal(scanner.Bytes(), &rec) == nil {
				add(rec.Id, rec.H, rec.In, rec.Out)
			}
		}
		_ = f.Close()
	}
	for id, a := range pending {
		add(id, a.hour, a.in, a.out)
	}
	return res
}

// QueryFlow 查询某隧道（taskId<=0 为全部隧道）自 since 以来的流量，聚合为 bucketSec 粒度
func (m *FlowStatManager) QueryFlow(taskId int, since time.Time, bucketSec int64) *FlowRange {	path := m.resolvePath()
	m.mu.Lock()
	// 内存中未落盘的当前增量也要算上
	pending := make(map[int]*tunnelFlowAccum, len(m.accum))
	for id, a := range m.accum {
		pending[id] = &tunnelFlowAccum{in: a.in, out: a.out, hour: a.hour}
	}
	m.mu.Unlock()

	res := &FlowRange{TaskId: taskId, Bucket: bucketSec, Points: []FlowStatRecord{}}
	agg := make(map[int64]*FlowStatRecord) // 桶起始 -> 记录
	bucketOf := func(ts int64) int64 {
		return ts / bucketSec * bucketSec
	}
	addPoint := func(id int, ts, in, out int64) {
		if taskId > 0 && id != taskId {
			return
		}
		if ts < since.Unix() {
			return
		}
		b := bucketOf(ts)
		p, ok := agg[b]
		if !ok {
			p = &FlowStatRecord{H: b}
			agg[b] = p
		}
		p.In += in
		p.Out += out
		res.Total.In += in
		res.Total.Out += out
	}

	// 读历史
	if f, err := os.Open(path); err == nil {
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			var rec FlowStatRecord
			if json.Unmarshal(scanner.Bytes(), &rec) == nil {
				addPoint(rec.Id, rec.H, rec.In, rec.Out)
			}
		}
		_ = f.Close()
	}
	// 叠加内存未落盘增量（按当前小时桶）
	for id, a := range pending {
		addPoint(id, a.hour, a.in, a.out)
	}

	for _, p := range agg {
		res.Points = append(res.Points, *p)
	}
	sort.Slice(res.Points, func(i, j int) bool { return res.Points[i].H < res.Points[j].H })
	return res
}

// StopFlowStat 停止后台落盘并冲刷所有增量（进程退出前调用）
func (m *FlowStatManager) StopFlowStat() {
	select {
	case <-m.stop:
	default:
		close(m.stop)
	}
	m.mu.Lock()
	for id, a := range m.accum {
		if a.in > 0 || a.out > 0 {
			m.appendRecord(FlowStatRecord{Id: id, H: a.hour, In: a.in, Out: a.out})
		}
	}
	m.mu.Unlock()
}
