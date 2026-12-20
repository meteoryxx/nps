package controllers

import (
	"testing"

	"ehang.io/nps/lib/file"
	"ehang.io/nps/server"
)

// TestTunnelViewsUseRunList 回归：隧道展示的运行状态必须以 server.RunList 为准。
// file.Tunnel.RunStatus 只在隧道列表接口 server.GetTunnel() 里被刷新，
// 直接读库对象（代理账号页、/api/tunnel/create|update 的单条响应）时是陈旧值。
func TestTunnelViewsUseRunList(t *testing.T) {
	const id = 987654

	notRunning := &file.Tunnel{Id: id, Mode: "tcp", RunStatus: false}
	if got := tunnelView(notRunning)["run_status"]; got != false {
		t.Fatalf("未启动时 tunnelView.run_status 应为 false，实际 %v", got)
	}
	if got := proxyTunnelBrief(notRunning)["run_status"]; got != false {
		t.Fatalf("未启动时 proxyTunnelBrief.run_status 应为 false，实际 %v", got)
	}

	server.RunList.Store(id, nil)
	defer server.RunList.Delete(id)

	if got := tunnelView(notRunning)["run_status"]; got != true {
		t.Fatalf("RunList 命中时 tunnelView.run_status 应为 true，实际 %v", got)
	}
	if got := proxyTunnelBrief(notRunning)["run_status"]; got != true {
		t.Fatalf("RunList 命中时 proxyTunnelBrief.run_status 应为 true，实际 %v", got)
	}

	// RunStatus 字段为 true 但 RunList 里没有：必须以 RunList 为准
	stale := &file.Tunnel{Id: id + 1, Mode: "tcp", RunStatus: true}
	if got := tunnelView(stale)["run_status"]; got != false {
		t.Fatalf("RunStatus 陈旧为 true 时 tunnelView 应以 RunList 为准，实际 %v", got)
	}
	if got := proxyTunnelBrief(stale)["run_status"]; got != false {
		t.Fatalf("RunStatus 陈旧为 true 时 proxyTunnelBrief 应以 RunList 为准，实际 %v", got)
	}
}
