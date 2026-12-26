//go:build windows

package fileutil

import "os"

// lockFile 在 Windows 上是 no-op：flock 机制不可用，跨进程互斥退化为
// 进程内 sync.Mutex 保护（notwork.Add / AppendToJSONFile 等调用方仍各自
// 持有互斥锁）。Windows 上多进程并发写同一文件仍不安全，应避免同时
// 运行多个实例（与 flock_unix.go 的注释一致）。
func lockFile(f *os.File) error { return nil }

// unlockFile 在 Windows 上是 no-op，与 lockFile 配对。
func unlockFile(f *os.File) {}
