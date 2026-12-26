//go:build !windows

package main

import "errors"

// launchHelpWindow 仅 Windows 需要保留子进程窗口；其他平台由 main 直接交给 cobra。
func launchHelpWindow() error {
	return errors.New("不支持的操作系统")
}
