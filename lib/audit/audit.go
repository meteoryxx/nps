package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"ehang.io/nps/lib/common"
)

const (
	maxMemoryEntries = 2000
	maxFileBytes     = 5 * 1024 * 1024
)

// Entry 是一条操作审计记录。
type Entry struct {
	Time   int64  `json:"time"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target"`
	Detail string `json:"detail"`
	IP     string `json:"ip"`
}

// Logger 以 JSONL 形式记录管理操作，并在内存保留最近记录供查询。
type Logger struct {
	mu      sync.Mutex
	path    string
	entries []Entry
}

var (
	once     sync.Once
	instance *Logger
)

// GetLogger 返回进程级审计日志器。
func GetLogger() *Logger {
	once.Do(func() {
		instance = NewLogger(common.GetRunPath())
	})
	return instance
}

// NewLogger 在 runPath/conf/audit.log 上创建审计日志器（测试可直接调用）。
func NewLogger(runPath string) *Logger {
	l := &Logger{path: filepath.Join(runPath, "conf", "audit.log")}
	l.load()
	return l
}

func (l *Logger) load() {
	f, err := os.Open(l.path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var list []Entry
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err == nil && e.Time > 0 {
			list = append(list, e)
		}
	}
	if len(list) > maxMemoryEntries {
		list = list[len(list)-maxMemoryEntries:]
	}
	l.entries = list
}

// Log 写入一条审计记录。
func (l *Logger) Log(e Entry) {
	if e.Time == 0 {
		e.Time = time.Now().Unix()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, e)
	if len(l.entries) > maxMemoryEntries {
		l.entries = l.entries[len(l.entries)-maxMemoryEntries:]
	}
	l.appendFileLocked(e)
}

func (l *Logger) appendFileLocked(e Entry) {
	if err := os.MkdirAll(filepath.Dir(l.path), 0755); err != nil {
		return
	}
	if st, err := os.Stat(l.path); err == nil && st.Size() > maxFileBytes {
		// 简单轮转：旧文件改名为 .1
		_ = os.Rename(l.path, l.path+".1")
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	b = append(b, '\n')
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	_, _ = f.Write(b)
	_ = f.Close()
}

// List 返回最近的审计记录（最新在前），limit<=0 时返回全部（最多 2000 条）。
func (l *Logger) List(limit int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.entries)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Entry, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, l.entries[i])
	}
	return out
}
