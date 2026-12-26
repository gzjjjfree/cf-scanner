// Package fileutil 提供原子文件写入：先写同目录临时文件并刷盘，再重命名
// 覆盖目标，写入中途崩溃/断电不会留下半截文件。scanner（WS 检测结果）与
// utils（扫描结果）共用，保证落盘模式一致。
//
// 另提供 WithFileLockTimeout：对"读-改-写"型文件（notwork.json /
// okresult.json）加跨进程排他锁（有界等待，见 flock_unix.go /
// flock_windows.go），防止多实例并发写坏；另一进程持锁卡死时不会让
// 调用方无限挂起。
package fileutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrLockBusy 是 tryLockFile 在锁被其他进程持有时返回的哨兵错误
// （见 flock_unix.go / flock_windows.go）。WithFileLockTimeout 据此
// 判定"锁忙，继续有界等待"，与其他加锁失败（立即返回错误）区分。
var ErrLockBusy = errors.New("file lock is busy")

// LockSupported 表示本平台是否支持跨进程文件锁：
//   - Linux/macOS：true（flock，见 flock_unix.go）；
//   - Windows：false（flock 不可用，退化为 no-op，见 flock_windows.go）——
//     跨进程互斥退化为进程内 sync.Mutex 保护（notwork.Add / AppendToJSONFile
//     等调用方仍各自持有互斥锁），多实例并发写同一文件可能互相覆盖更新。
//
// 调用方（CLI/前端）据此识别锁不受支持的平台并提示用户避免并发运行多实例。
var LockSupported = lockSupported

// lockPollInterval 是 WithFileLockTimeout 超时模式下等待锁的轮询间隔。
const lockPollInterval = 50 * time.Millisecond

// WithFileLockTimeout 在持有 path 对应锁文件（path + ".lock"）的跨进程
// 排他锁期间执行 fn：多个进程同时对同一文件做"读-改-写"时不会互相覆盖。
// 但以有界超时等待锁：timeout 内未拿到锁则返回错误而非无限阻塞——防止
// 另一进程持锁卡死时，扫描收尾（写黑名单/结果文件）被无限挂起。超时意味着
// 本次写入未执行，由调用方决定处理方式（记日志跳过/中止），目标文件保持
// 旧内容不变。
//
// 锁加在独立的 .lock 文件上而非目标文件本身：目标文件经原子 rename 替换后
// inode 会变，若直接锁目标文件，新打开者锁的是新 inode，互斥失效；
// 锁文件 inode 稳定，rename 不影响锁。锁文件保留不删除（仅占几十字节，
// 删除会重新引入"两个进程各开各的锁文件"的竞态）。
//
// Windows 上 flock 不可用，退化为 no-op，立即成功（不会超时，见
// flock_windows.go），调用方仍应持有进程内互斥锁；平台是否支持跨进程锁
// 经 LockSupported 暴露，调用方可据此识别并提示用户。
//
// 与 WriteFileAtomic 一致：目标目录不存在时自动创建。
func WithFileLockTimeout(path string, timeout time.Duration, fn func() error) error {
	f, lockPath, err := openLockFile(path)
	if err != nil {
		return err
	}
	defer f.Close()

	deadline := time.Now().Add(timeout)
	for {
		err := tryLockFile(f)
		if err == nil {
			defer unlockFile(f)
			return fn()
		}
		if !errors.Is(err, ErrLockBusy) {
			return fmt.Errorf("获取文件锁 %s 失败: %w", lockPath, err)
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("等待文件锁 %s 超时（%v）：另一进程可能持有锁未释放", lockPath, timeout)
		}
		time.Sleep(lockPollInterval)
	}
}

// openLockFile 创建目标目录（如缺失）并打开锁文件（path + ".lock"）。
// 与 WriteFileAtomic 行为对齐：目标目录不存在时先创建，
// 否则锁文件的 OpenFile 会因父目录缺失而失败。
func openLockFile(path string) (*os.File, string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, "", fmt.Errorf("创建目录失败: %v", err)
	}

	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return nil, "", fmt.Errorf("创建锁文件 %s 失败: %w", lockPath, err)
	}
	return f, lockPath, nil
}

// WriteFileAtomic 把 data 原子地写入 path：目录不存在时先创建，再写同目录
// 临时文件并刷盘，最后重命名覆盖目标。任何失败路径都会清理临时文件，
// 目标文件始终保持完整（旧内容或新内容，不会是半截）。
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("创建目录失败: %v", err)
	}

	// 固定模式而非拼接目标文件名：path 的文件名可能含 * / ? 等字符
	// （Linux 合法文件名），拼进 CreateTemp 模式会干扰模式解析。
	tmp, err := os.CreateTemp(dir, ".cf-scanner-*.tmp")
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
