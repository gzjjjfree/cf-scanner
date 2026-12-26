package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/gzjjjfree/cf-scanner/cmd"
)

func main() {
	runtime.GOMAXPROCS(runtime.NumCPU())

	if len(os.Args) == 1 {
		fmt.Println("\n[提示] 终端已就绪。")
		fmt.Println("请输入命令： ./cf-scanner.exe -h 查看帮助信息")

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
