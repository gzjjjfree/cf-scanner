package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/gzjjjfree/cf-scanner/cmd"
)

func main() {
	if len(os.Args) == 1 {
		fmt.Println("\n[提示] 终端已就绪。")
		fmt.Println(usageHint())

		// 判断操作系统
		if runtime.GOOS == "windows" {
			if err := launchHelpWindow(); err != nil {
				fmt.Println("启动终端失败:", err)
			}
			return // 退出父进程，让子进程（CMD）接管
		}
	}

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
