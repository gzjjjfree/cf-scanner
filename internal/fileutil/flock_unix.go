//go:build !windows

package fileutil

import (
	"os"

	"golang.org/x/sys/unix"
)

// lockFile 对 f 的文件描述符获取排他 flock（阻塞直到拿到锁）。
// flock 是建议性锁：同一文件被多个进程打开时互斥，
// 用于保护 notwork.json / okresult.json 等"读-改-写"文件不被
// 多实例并发写坏（进程内另有 sync.Mutex，见各调用方）。
func lockFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX)
}

// unlockFile 释放 f 上的 flock。错误忽略：关闭 fd 也会释放锁，
// 此调用只是显式提前释放。
func unlockFile(f *os.File) {
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
