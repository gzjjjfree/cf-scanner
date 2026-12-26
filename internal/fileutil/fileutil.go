// Package fileutil 提供原子文件写入：先写同目录临时文件并刷盘，再重命名
// 覆盖目标，写入中途崩溃/断电不会留下半截文件。scanner（WS 检测结果）与
// utils（扫描结果）共用，保证落盘模式一致。
package fileutil

import (
	"fmt"
	"os"
	"path/filepath"
)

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
