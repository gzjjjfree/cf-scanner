//go:build !windows

package fileutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// L3 回归保护：另一持有者占用锁时，WithFileLockTimeout 必须在超时后
// 返回错误而非无限阻塞（阻塞式 LOCK_EX 会让扫描收尾无限挂起）；
// fn 不得被执行，目标文件保持旧内容。持有者释放后应能正常加锁。
func TestWithFileLockTimeoutTimesOutWhenHeld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")

	// 模拟另一持有者：独立 fd 上阻塞式 LOCK_EX（flock 按 open file
	// description 互斥，同进程不同 fd 同样争用）
	holder, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		t.Fatalf("打开锁文件失败: %v", err)
	}
	defer holder.Close()
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX); err != nil {
		t.Fatalf("持有者加锁失败: %v", err)
	}

	fnCalled := false
	start := time.Now()
	err = WithFileLockTimeout(path, 200*time.Millisecond, func() error {
		fnCalled = true
		return nil
	})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("锁被占用时 WithFileLockTimeout 应返回超时错误")
	}
	if !strings.Contains(err.Error(), "超时") {
		t.Errorf("错误应提示超时，实际: %v", err)
	}
	if fnCalled {
		t.Error("超时路径不得执行 fn")
	}
	if elapsed > 5*time.Second {
		t.Errorf("超时应及时返回，实际耗时 %v", elapsed)
	}
	if elapsed < 150*time.Millisecond {
		t.Errorf("应等待接近 timeout 时长，实际耗时 %v", elapsed)
	}

	// 持有者释放后：同一函数应能正常加锁执行
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_UN); err != nil {
		t.Fatalf("持有者解锁失败: %v", err)
	}
	if err := WithFileLockTimeout(path, time.Second, func() error { return nil }); err != nil {
		t.Fatalf("锁释放后加锁应成功: %v", err)
	}
}
