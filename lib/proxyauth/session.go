package proxyauth

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxTargetEntries 限制单隧道统计的目标数量，防止被随机目标撑爆内存。
const maxTargetEntries = 500

// TargetStat 是按目标地址聚合的连接统计。
type TargetStat struct {
	Addr  string `json:"addr"`
	Conns int64  `json:"conns"`
}

// Session 表示一次通过认证的代理会话，负责并发槽位与流量计量。
type Session struct {
	m        *Manager
	tunnelId int
	username string
	mu       sync.Mutex
	in       int64
	out      int64
	closed   bool
}

// Acquire 在账号通过认证后占用一个并发槽位，并检查流量配额、并发与 QPS 上限。
func (m *Manager) Acquire(tunnelId int, username string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	acct := m.findByNameLocked(tunnelId, username)
	if acct == nil {
		return nil, ErrNoAccount
	}
	rt := m.runtimeLocked(tunnelId, username)
	now := time.Now()
	if !acct.Enabled {
		rt.rejected++
		return nil, ErrDisabled
	}
	if acct.ExpireAt > 0 && acct.ExpireAt <= now.Unix() {
		rt.rejected++
		return nil, ErrExpired
	}
	if acct.FlowLimit > 0 && acct.FlowIn+acct.FlowOut >= acct.FlowLimit {
		rt.rejected++
		return nil, ErrFlowLimit
	}
	if acct.MaxConn > 0 && rt.nowConn >= acct.MaxConn {
		rt.rejected++
		return nil, ErrConnLimit
	}
	if acct.QPS > 0 {
		if rt.windowAt.IsZero() || now.Sub(rt.windowAt) >= time.Second {
			rt.windowAt = now
			rt.windowHits = 0
		}
		if rt.windowHits >= acct.QPS {
			rt.rejected++
			return nil, ErrRateLimit
		}
		rt.windowHits++
	}
	rt.nowConn++
	rt.totalConn++
	return &Session{m: m, tunnelId: tunnelId, username: username}, nil
}

func (m *Manager) release(tunnelId int, username string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rt := m.run[runKey(tunnelId, username)]; rt != nil && rt.nowConn > 0 {
		rt.nowConn--
	}
}

func (m *Manager) addFlow(tunnelId int, username string, in, out int64) {
	if in == 0 && out == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	acct := m.findByNameLocked(tunnelId, username)
	if acct == nil {
		return
	}
	acct.FlowIn += in
	acct.FlowOut += out
	m.dirty = true
}

func (m *Manager) recordTarget(tunnelId int, addr string) {
	addr = normalizeTarget(addr)
	if addr == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	byAddr := m.targets[tunnelId]
	if byAddr == nil {
		byAddr = make(map[string]*TargetStat)
		m.targets[tunnelId] = byAddr
	}
	st := byAddr[addr]
	if st == nil {
		if len(byAddr) >= maxTargetEntries {
			return
		}
		st = &TargetStat{Addr: addr}
		byAddr[addr] = st
	}
	st.Conns++
}

func normalizeTarget(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	return strings.ToLower(addr)
}

// AddFlow 累加本次会话的入站/出站字节数。
func (s *Session) AddFlow(in, out int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.in += in
	s.out += out
	s.mu.Unlock()
	s.m.addFlow(s.tunnelId, s.username, in, out)
}

// RecordTarget 记录一次访问的目标地址（用于 Top 目标统计）。
func (s *Session) RecordTarget(addr string) {
	if s == nil {
		return
	}
	s.m.recordTarget(s.tunnelId, addr)
}

// Close 释放并发槽位（重复调用安全）。
func (s *Session) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.m.release(s.tunnelId, s.username)
}

// Username 返回会话所属账号名。
func (s *Session) Username() string {
	if s == nil {
		return ""
	}
	return s.username
}

// Wrap 用计量连接包装入站连接：统计读写字节数，并在关闭时释放并发槽位。
func (s *Session) Wrap(c net.Conn) net.Conn {
	if s == nil || c == nil {
		return c
	}
	return &meterConn{Conn: c, s: s}
}

type meterConn struct {
	net.Conn
	s    *Session
	once sync.Once
}

func (c *meterConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.s.AddFlow(int64(n), 0)
	}
	return n, err
}

func (c *meterConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.s.AddFlow(0, int64(n))
	}
	return n, err
}

func (c *meterConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.s.Close() })
	return err
}

// Targets 返回指定隧道的 Top 目标（按连接数降序），limit<=0 表示全部。
func (m *Manager) Targets(tunnelId int, limit int) []TargetStat {
	m.mu.Lock()
	defer m.mu.Unlock()
	byAddr := m.targets[tunnelId]
	out := make([]TargetStat, 0, len(byAddr))
	for _, st := range byAddr {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Conns != out[j].Conns {
			return out[i].Conns > out[j].Conns
		}
		return out[i].Addr < out[j].Addr
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
