package apitoken

import (
	"errors"
	"os"
	"testing"
)

// Windows 上目标文件被杀毒/索引器短暂占用时 os.Rename 会报 Access is denied，
// 落盘必须先重试，再退化为直接覆盖写，不能让保存整体失败。
func TestSaveRetriesRenameOnTransientFailure(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	if _, _, err := m.Create(Options{Name: "first"}); err != nil {
		t.Fatalf("create: %v", err)
	}

	old := renameFile
	defer func() { renameFile = old }()
	calls := 0
	renameFile = func(from, to string) error {
		calls++
		if calls < 3 {
			return errors.New("Access is denied.")
		}
		return old(from, to)
	}

	if _, _, err := m.Create(Options{Name: "second"}); err != nil {
		t.Fatalf("临时占用时应重试成功: %v", err)
	}
	if calls < 3 {
		t.Fatalf("应至少重试 3 次，实际 %d", calls)
	}
	if got := len(NewManager(dir).List()); got != 2 {
		t.Fatalf("重试成功后应落盘 2 个 token，实际 %d", got)
	}
}

func TestSaveFallsBackWhenRenameBlocked(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	if _, _, err := m.Create(Options{Name: "first"}); err != nil {
		t.Fatalf("create: %v", err)
	}

	old := renameFile
	defer func() { renameFile = old }()
	renameFile = func(from, to string) error { return errors.New("Access is denied.") }

	if _, _, err := m.Create(Options{Name: "second"}); err != nil {
		t.Fatalf("改名一直被占用时应退化为直接覆盖写: %v", err)
	}
	m2 := NewManager(dir)
	if got := len(m2.List()); got != 2 {
		t.Fatalf("兜底写入后应落盘 2 个 token，实际 %d", got)
	}
	if _, err := os.Stat(m.path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("临时文件应被清理，stat err=%v", err)
	}
}
