// Package fileutil 提供原子文件写入：先写同目录临时文件并刷盘，再重命名
// 覆盖目标，写入中途崩溃/断电不会留下半截文件。scanner（WS 检测结果）与
// utils（扫描结果）共用，保证落盘模式一致。
//
// 另提供 WithFileLock：对"读-改-写"型文件（notwork.json / okresult.json）
// 加跨进程排他锁，防止多实例并发写坏（见 flock_unix.go / flock_windows.go）。
package fileutil

import (
	"fmt"
	"os"
	"path/filepath"
)

// WithFileLock 在持有 path 对应锁文件（path + ".lock"）的跨进程排他锁期间
// 执行 fn：多个进程同时对同一文件做"读-改-写"时不会互相覆盖。
//
// 锁加在独立的 .lock 文件上而非目标文件本身：目标文件经原子 rename 替换后
// inode 会变，若直接锁目标文件，新打开者锁的是新 inode，互斥失效；
// 锁文件 inode 稳定，rename 不影响锁。锁文件保留不删除（仅占几十字节，
// 删除会重新引入"两个进程各开各的锁文件"的竞态）。
//
// Windows 上 flock 不可用，退化为 no-op（见 flock_windows.go），
// 调用方仍应持有进程内互斥锁。
func WithFileLock(path string, fn func() error) error {
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return fmt.Errorf("创建锁文件 %s 失败: %w", lockPath, err)
	}
	defer f.Close()

	if err := lockFile(f); err != nil {
		return fmt.Errorf("获取文件锁 %s 失败: %w", lockPath, err)
	}
	defer unlockFile(f)

	return fn()
}

// WriteFileAtomic 把 data 原子地写入 path：目录不存在时先创建，再写同目录
// 临时文件并刷盘，最后重命名覆盖目标。任何失败路径都会清理临时文件，
// 目标文件始终保持完整（旧内容或新内容，不会是半截）。
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("创建目录失败: %v", err)
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %v", err)
	}
	tmpName := tmp.Name()
	committed := false
	closed := false
	defer func() {
		if !committed {
			if !closed {
				tmp.Close()
			}
			os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("写入临时文件失败: %v", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("刷新临时文件失败: %v", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %v", err)
	}
	closed = true

	// 保留目标文件权限；CreateTemp 默认 0600
	mode := os.FileMode(0644)
	if info, statErr := os.Stat(path); statErr == nil {
		mode = info.Mode().Perm()
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return fmt.Errorf("设置临时文件权限失败: %v", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("替换文件失败: %v", err)
	}
	committed = true

	// 让目录条目落盘（POSIX 支持，失败不影响文件本身的完整性）
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
