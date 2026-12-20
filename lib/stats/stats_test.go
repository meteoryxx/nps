package stats

import (
	"testing"
)

func TestRecordSnapshotTotalsReset(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)

	m.Record(Record{HostId: 1, Host: "a.example.com", IP: "1.1.1.1", Status: 200, ReqBytes: 10, RespBytes: 100, DurationMs: 20})
	m.Record(Record{HostId: 1, Host: "a.example.com", IP: "1.1.1.1", Status: 302, ReqBytes: 5, RespBytes: 0, DurationMs: 10})
	m.Record(Record{HostId: 1, Host: "a.example.com", IP: "2.2.2.2", Status: 404})
	m.Record(Record{HostId: 1, Host: "a.example.com", IP: "2.2.2.2", Status: 500})
	m.Record(Record{HostId: 2, Host: "b.example.com", IP: "3.3.3.3", Status: 200})

	snap := m.Snapshot()
	if len(snap) != 2 {
		t.Fatalf("expected 2 hosts, got %d", len(snap))
	}
	if snap[0].HostId != 1 || snap[0].Requests != 4 || snap[1].HostId != 2 {
		t.Fatalf("unexpected order: %+v", snap)
	}
	a := snap[0]
	if a.Status2xx != 1 || a.Status3xx != 1 || a.Status4xx != 1 || a.Status5xx != 1 {
		t.Fatalf("unexpected status counts: %+v", a)
	}
	if a.ReqBytes != 15 || a.RespBytes != 100 || a.AvgMs != 7 {
		t.Fatalf("unexpected bytes/avg: %+v", a)
	}
	if a.LastSeen == 0 {
		t.Fatalf("LastSeen should be set")
	}
	if len(a.TopIPs) != 2 {
		t.Fatalf("expected 2 top ips, got %+v", a.TopIPs)
	}
	if a.TopIPs[0].IP != "1.1.1.1" || a.TopIPs[0].Count != 2 || a.TopIPs[1].IP != "2.2.2.2" {
		t.Fatalf("unexpected top ips: %+v", a.TopIPs)
	}
	if len(a.Series) != 60 {
		t.Fatalf("series length expected 60, got %d", len(a.Series))
	}
	if a.Series[59] != 4 {
		t.Fatalf("last series bucket expected 4, got %d", a.Series[59])
	}

	tot := m.Totals()
	if tot["requests"] != 5 || tot["hosts"] != 2 || tot["s2xx"] != 2 || tot["s3xx"] != 1 ||
		tot["s4xx"] != 1 || tot["s5xx"] != 1 || tot["req_bytes"] != 15 || tot["resp_bytes"] != 100 {
		t.Fatalf("unexpected totals: %+v", tot)
	}

	// Stop 会落盘，可重新加载
	m.Stop()
	m2 := NewManager(dir)
	snap2 := m2.Snapshot()
	if len(snap2) != 2 || snap2[0].HostId != 1 || snap2[0].Requests != 4 {
		t.Fatalf("reload mismatch: %+v", snap2)
	}
	m2.Reset()
	if got := m2.Snapshot(); len(got) != 0 {
		t.Fatalf("expected empty after reset, got %+v", got)
	}
	if tot2 := m2.Totals(); tot2["requests"] != 0 || tot2["hosts"] != 0 {
		t.Fatalf("expected zero totals after reset, got %+v", tot2)
	}
	m2.Stop()
}
