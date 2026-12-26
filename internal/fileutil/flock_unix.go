//go:build !windows

package fileutil

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// lockSupported 表示本平台支持跨进程文件锁（flock），供 fileutil.LockSupported 引用。
const lockSupported = true

// tryLockFile 以非阻塞方式尝试获取 f 文件描述符上的排他 flock：
// 成功返回 nil；锁被其他持有者占用时返回 ErrLockBusy（EWOULDBLOCK/
// EAGAIN，Linux 上两者同值）；其他失败返回原始错误。
// flock 是建议性锁：同一文件被多个进程打开时互斥，供 WithFileLockTimeout
// 做有界等待，保护 notwork.json / okresult.json 等"读-改-写"文件不被
// 多实例并发写坏（进程内另有 sync.Mutex，见各调用方）。
func tryLockFile(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrLockBusy
	}
	return err
}

// unlockFile 释放 f 上的 flock。错误忽略：关闭 fd 也会释放锁，
// 此调用只是显式提前释放。
func unlockFile(f *os.File) {
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
