package audit

import (
	"testing"
)

func TestLogListAndReload(t *testing.T) {
	dir := t.TempDir()
	l := NewLogger(dir)
	for i := 1; i <= 3; i++ {
		l.Log(Entry{Actor: "admin", Action: "host.edit", Target: "example.com", Detail: "test"})
	}
	all := l.List(0)
	if len(all) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(all))
	}
	if all[0].Time == 0 || all[0].Action != "host.edit" || all[0].Actor != "admin" {
		t.Fatalf("unexpected entry: %+v", all[0])
	}
	if got := l.List(2); len(got) != 2 {
		t.Fatalf("limit=2 expected 2, got %d", len(got))
	}
	if got := l.List(100); len(got) != 3 {
		t.Fatalf("limit>len expected 3, got %d", len(got))
	}
	if got := l.List(-1); len(got) != 3 {
		t.Fatalf("negative limit expected all 3, got %d", len(got))
	}
	// 重新加载
	l2 := NewLogger(dir)
	if got := l2.List(0); len(got) != 3 {
		t.Fatalf("reload expected 3, got %d", len(got))
	}
}

func TestMaxMemoryEntries(t *testing.T) {
	dir := t.TempDir()
	l := NewLogger(dir)
	n := maxMemoryEntries + 10
	for i := 0; i < n; i++ {
		l.Log(Entry{Actor: "a", Action: "x"})
	}
	if got := len(l.List(0)); got != maxMemoryEntries {
		t.Fatalf("expected cap %d, got %d", maxMemoryEntries, got)
	}
}
