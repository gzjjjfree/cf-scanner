package fileutil

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestWriteFileAtomicWritesContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "result.json")
	if err := WriteFileAtomic(path, []byte(`{"a":1}`)); err != nil {
		t.Fatalf("写入失败: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"a":1}` {
		t.Errorf("内容 = %q, want %q", data, `{"a":1}`)
	}
}

func TestWriteFileAtomicOverwritesExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.json")
	if err := WriteFileAtomic(path, []byte("old")); err != nil {
		t.Fatalf("首次写入失败: %v", err)
	}
	if err := WriteFileAtomic(path, []byte("new")); err != nil {
		t.Fatalf("覆盖写入失败: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new" {
		t.Errorf("内容 = %q, want %q", data, "new")
	}
}

func TestWriteFileAtomicLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "result.json")
	if err := WriteFileAtomic(path, []byte("data")); err != nil {
		t.Fatalf("写入失败: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "result.json" {
		t.Errorf("目录残留文件: %v（期望只有 result.json）", entries)
	}
}

func TestWriteFileAtomicPreservesExistingMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("new")); err != nil {
		t.Fatalf("写入失败: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("权限 = %v, want 0600（应保留原文件权限）", info.Mode().Perm())
	}
}

func TestWithFileLockRunsFnAndPropagatesError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")

	sentinel := errors.New("boom")
	err := WithFileLock(path, func() error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Errorf("错误 = %v, want %v（fn 的错误应原样返回）", err, sentinel)
	}

	// fn 正常返回时错误应为 nil，且锁文件被创建（有意保留）
	if err := WithFileLock(path, func() error { return nil }); err != nil {
		t.Fatalf("正常路径失败: %v", err)
	}
	if _, statErr := os.Stat(path + ".lock"); statErr != nil {
		t.Errorf("锁文件未创建: %v", statErr)
	}
}

func TestWithFileLockSerializesConcurrentFn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")

	// 同一进程内两个 goroutine 各自打开锁文件（独立 fd），flock 仍互斥：
	// 并发读-改-写不应丢失更新。
	var mu sync.Mutex
	count := 0
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WithFileLock(path, func() error {
				mu.Lock()
				count++
				mu.Unlock()
				return nil
			}); err != nil {
				t.Errorf("加锁失败: %v", err)
			}
		}()
	}
	wg.Wait()
	if count != 20 {
		t.Errorf("count = %d, want 20（锁未串行化）", count)
	}
}

func TestWithFileLockFailsOnUnusablePath(t *testing.T) {
	// 锁文件路径落在普通文件之下（ENOTDIR）：应返回错误而非 panic
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := WithFileLock(filepath.Join(blocker, "data.json"), func() error { return nil }); err == nil {
		t.Fatal("期望锁文件创建失败，实际返回 nil")
	}
}
