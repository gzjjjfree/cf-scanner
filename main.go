package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/gzjjjfree/cf-scanner/v2/cmd"
)

func main() {
	if len(os.Args) == 1 && runtime.GOOS == "windows" {
		fmt.Println("\n[提示] 终端已就绪。")
		fmt.Println(usageHint())

		if err := launchHelpWindow(); err != nil {
			fmt.Println("启动终端失败:", err)
		}
		// launchHelpWindow 用 cmd /K 打开帮助窗口（窗口保留以便阅读帮助），
		// 内部 cmd.Run() 会阻塞到用户关闭该窗口后才返回，随后父进程退出。
		return
	}

	// 非 Windows 无参数时直接交给 cobra 打印帮助，避免自定义提示与
	// cobra help 两段帮助信息叠加冗余。
	cmd.Execute()
}

// usageHint 返回当前平台的可执行文件名与帮助命令提示。
func usageHint() string {
	exe := "cf-scanner"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	return fmt.Sprintf("请输入命令： ./%s -h 查看帮助信息", exe)
}
