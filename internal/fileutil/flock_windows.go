//go:build windows

package fileutil

import "os"

// lockSupported 表示本平台不支持跨进程文件锁（flock 不可用，退化为 no-op），
// 供 fileutil.LockSupported 引用：调用方据此识别锁不受支持的平台，
// 提示用户避免同时运行多个实例。
const lockSupported = false

// tryLockFile 在 Windows 上是 no-op：flock 机制不可用，锁视为立即可得，
// WithFileLockTimeout 在本平台不会超时。跨进程互斥退化为进程内
// sync.Mutex 保护（notwork.Add / AppendToJSONFile 等调用方仍各自持有
// 互斥锁）。Windows 上多进程并发写同一文件仍不安全，应避免同时运行
// 多个实例。
func tryLockFile(f *os.File) error { return nil }

// unlockFile 在 Windows 上是 no-op，与 tryLockFile 配对。
func unlockFile(f *os.File) {}
