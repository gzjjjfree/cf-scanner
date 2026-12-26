//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// launchHelpWindow 打开一个保持窗口的 cmd 实例并显示帮助。
//
// cmd.exe 自己的引号解析与 exec.Cmd 默认的参数转义算法不同，手动分传参数
// 会让含空格/括号的路径被误切；这里直接构造完整命令行并通过
// SysProcAttr.CmdLine 交给 CreateProcess。/S 会剥掉 /K 后字符串的首尾引号，
// 所以外层再加一对引号，保留用于引用可执行路径的引号：
//
//	cmd /S /K ""C:\Program Files (x86)\cf-scanner.exe" -h"
func launchHelpWindow() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}

	// 路径中的引号会破坏 cmd /S 的引号剥离规则（且 Windows 路径本身
	// 不允许含引号），直接拒绝而不是拼出被截断的命令行。
	if strings.ContainsRune(executable, '"') {
		return fmt.Errorf("可执行路径包含非法引号字符: %q", executable)
	}

	cmd := exec.Command("cmd")
	cmd.Args = nil // 命令行由 CmdLine 完整给出，不再使用参数转义
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: fmt.Sprintf(`cmd /S /K ""%s" -h"`, executable),
	}

	// 将新进程的输入输出直接挂载到当前创建的窗口
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	return cmd.Run()
}
