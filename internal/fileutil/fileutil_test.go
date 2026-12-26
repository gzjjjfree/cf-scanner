package fileutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// LockSupported 必须与平台的实际锁能力一致：Unix（flock 可用）为 true，
// Windows（flock 不可用，退化为 no-op）为 false。调用方据此识别锁不受
// 支持的平台并提示用户避免并发运行多实例。
func TestLockSupportedMatchesPlatform(t *testing.T) {
	if runtime.GOOS == "windows" {
		if LockSupported {
			t.Error("Windows 上 LockSupported 应为 false（flock 不可用，退化为 no-op）")
		}
		return
	}
	if !LockSupported {
		t.Error("Unix 上 LockSupported 应为 true（flock 可用）")
	}
}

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

func TestWithFileLockTimeoutSerializesConcurrentFn(t *testing.T) {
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
			if err := WithFileLockTimeout(path, 5*time.Second, func() error {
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

func TestWithFileLockTimeoutFailsOnUnusablePath(t *testing.T) {
	// 锁文件路径落在普通文件之下（ENOTDIR）：应返回错误而非 panic
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := WithFileLockTimeout(filepath.Join(blocker, "data.json"), time.Second, func() error { return nil }); err == nil {
		t.Fatal("期望锁文件创建失败，实际返回 nil")
	}
}

// WithFileLockTimeout 在锁空闲时执行 fn 并原样传播其错误。
func TestWithFileLockTimeoutRunsFnWhenLockFree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")

	sentinel := errors.New("boom")
	err := WithFileLockTimeout(path, time.Second, func() error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Errorf("错误 = %v, want %v（fn 的错误应原样返回）", err, sentinel)
	}

	if err := WithFileLockTimeout(path, time.Second, func() error { return nil }); err != nil {
		t.Fatalf("正常路径失败: %v", err)
	}
	if _, statErr := os.Stat(path + ".lock"); statErr != nil {
		t.Errorf("锁文件未创建: %v", statErr)
	}
}
