package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"syscall"

	"github.com/gzjjjfree/cf-scanner/scanner"
	"github.com/gzjjjfree/cf-scanner/utils"
	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
)

// 定义一个全局变量，初始为空。编译时 GitHub Actions 会把版本号注入到这里。
var Version = "dev-build"

var rootCmd = &cobra.Command{
	Use:   "cf-scanner",
	Short: "高性能 Cloudflare IP 优选工具",
	Long: `🚀 Cloudflare IP Scanner (Cli 版)
能够快速扫描 IP 段，根据延迟和下载速度筛选出最优质的 Cloudflare 节点。
输出的结果文件可以当输入的 IP 列表文件进行精选
输出的 json 文件格式是 v2ray 改版 v5-result 读取 IP 池的格式`,
	Run: func(cmd *cobra.Command, args []string) {
		scanner.Conf.Check()

		// Set up SIGINT handler for graceful shutdown.
		// When user presses Ctrl+C, the context will be cancelled instead of killing the process immediately.
		// This allows keyboard.Close() to execute and restore the terminal to normal mode.
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT)
		go func() {
			<-sigChan
			// Ctrl+C pressed, cancel the scan gracefully
			scanner.CancelScan()
		}()

		// 是否显示 Web GUI
		//if scanner.Conf.ShowWeb && runtime.GOOS != "linux" {
		//	// 在另一个线程启动 Web 服务，防止阻塞
		//	go func() {
		//		webUI.Makeweb()
		//	}()
		//
		//	// 给服务器一点启动时间（比如 500ms），然后打开浏览器
		//	time.Sleep(time.Millisecond * 500)
		//	webUI.OpenBrowser("http://127.0.0.1:8090")
		//	// 保持主进程不退出
		//	select {}
		//}

		// 优先处理版本号逻辑
		if scanner.Conf.ShowVer {
			fmt.Printf("cf-scanner version %s\n", Version)
			return
		}

		scanner.StatusMutex.Lock()
		var ctx context.Context
		ctx, scanner.CancelScan = context.WithCancel(context.Background())
		scanner.StatusMutex.Unlock()

		keyDone := make(chan struct{})
		// 启动一个后台协程专门盯着键盘
		go scanner.ListenForStopKey(ctx, scanner.CancelScan, keyDone)

		// 统一的清理出口：无论从哪个分支返回（正常结束、Ctrl+C、Esc、提前 return），
		// 都由这里取消扫描上下文并等待键盘监听协程退出（keyboard.Close() 已执行完毕），
		// 避免终端残留原始模式。函数体内各处无需再显式调用 CancelScan。
		defer func() {
			if scanner.CancelScan != nil {
				scanner.CancelScan() // 通知后台协程退出
			}
			<-keyDone // 阻塞等待，直到 keyboard.Close() 执行完毕
		}()

		// 优先处理版本号逻辑
		if scanner.Conf.DownloadV5 {
			fmt.Printf("正在下载 v5-result (release tag: %s)\n", scanner.Conf.V5Tag)
			targetURL := utils.GetDownloadURL("https://github.com/gzjjjfree/v5-result/releases/download", scanner.Conf.V5Tag, "v5-result")
			fileName := path.Base(targetURL)

			// 1. 获取可执行文件所在的目录
			exePath, err := os.Executable()
			if err != nil {
				fmt.Printf("无法获取可执行文件路径: %v\n", err)
				return
			}
			exeDir := filepath.Dir(exePath) // 获取 /home/.../build/bin 这个目录

			// 2. 拼接完整的目标路径
			fullPath := filepath.Join(exeDir, fileName)
			fmt.Println("下载目录在: ", exeDir)

			// 3. 完整性校验：优先使用用户通过 --v5-sha256 固定的摘要，
			//    否则向 GitHub API 获取该 release 资产的官方 digest；
			//    API 不可达时告警并跳过校验（下载仍走 HTTPS）。
			expectedSHA256 := scanner.Conf.V5SHA256
			if expectedSHA256 == "" {
				if digest, derr := utils.FetchGitHubAssetDigest(ctx, "gzjjjfree/v5-result", scanner.Conf.V5Tag, fileName); derr != nil {
					fmt.Printf("⚠️ 无法获取官方校验和 (%v)，跳过完整性校验\n", derr)
				} else {
					expectedSHA256 = digest
					fmt.Printf("已获取官方 SHA256: %s\n", digest)
				}
			}

			if derr := utils.DownloadVerifiedExecutable(ctx, targetURL, fullPath, expectedSHA256, BridgeLogger); derr != nil {
				fmt.Printf("下载失败: %v\n", derr)
				return
			}
			fmt.Println(utils.DownloadMsg)
			return
		}

		if !scanner.Conf.ShouldRun {
			// 检测 WS 连接可用性
			if scanner.Conf.Wsconnet != "" {
				fmt.Printf("正在检测 WS 连接可用性...\n")

				// 传入域名和两个文件路径
				// 假设域名来自于你的配置 scanner.Conf.SniDomain
				err := scanner.Conf.CheckWSConnections(scanner.Conf.SniDomain, "result/result1.json", "result/result.json")

				if err != nil {
					fmt.Printf("检测过程中发生错误: %v\n", err)
				} else {
					fmt.Printf("WS 连接检测完成！\n")
				}

				return
			}

			// 如果用户没传 --run，则打印帮助并退出
			cmd.Help()
			return
		}

		defer func() {
			scanner.StatusMutex.Lock()
			defer scanner.StatusMutex.Unlock()
			scanner.Status.WaitStop = false
		}()

		// 打印启动参数预览（可选）
		fmt.Printf("🎯 开始扫描任务...\n")
		fmt.Printf("   [文件]: %s  [并发]: %d  [抽样]: %d/段  [目标]: %s\n", scanner.Conf.FilePath, scanner.Conf.NThreads, scanner.Conf.TestNum, scanner.Conf.SniDomain)
		fmt.Printf("   [过滤]: 延迟 <%dms, 最低下载速度 >%v, 保留的数量 %v, 扫描超时 %ds, 测速超时 %ds \n\n", scanner.Conf.MinLatency, scanner.Conf.MinSpeed, scanner.Conf.FinalCount, scanner.Conf.ScanTimeout, scanner.Conf.SpeedTimeout)

		scanner.StatusMutex.Lock()
		scanner.Status.WaitStop = false
		scanner.StatusMutex.Unlock()

		// 对 IP 段进行随机抽样
		ipGroups, actualTaskCount := utils.ParseIP(ctx, scanner.Conf.FilePath, scanner.Conf.TestNum, BridgeLogger)
		if actualTaskCount <= 0 {
			fmt.Println("读取 IP 文件出错，结束扫描！")
			return
		}

		// 扫描延迟
		finalResults := scanner.RunScanPool(ctx, ipGroups, scanner.Conf.NThreads, scanner.Conf.SniDomain, scanner.Conf.MinLatency, actualTaskCount, BridgeLogger)

		if len(finalResults) == 0 {
			fmt.Println("\n❌ 提示：没有任何 IP 通过第一阶段连通性/延迟测试！")
			fmt.Println("👉 如果您在移动网络下使用自定义域名（如 -d 域名），通常由以下原因导致：")
			fmt.Println("1. 移动网络运营商封锁或限制了直接对境外 Cloudflare Anycast IP 443 端口的 TCP 探测。")
			fmt.Println("2. 自定义域名（如 www.gzbao.top）未托管在 Cloudflare 并在后台开启 CDN 代理（橙色小云朵），导致 TLS 握手拒绝。")
			fmt.Println("建议：请尝试在 Wi-Fi 环境下测试，或确保自定义域名已正确接入 Cloudflare，或使用 VPN/代理工具辅助。")
		}

		// 输出前 outCount 名
		//fmt.Printf("\n--- 优选结果 Top %v 最后结果 %v---\n", scanner.Conf.FinalCount*2, len(finalResults))
		//for i := 0; i < len(finalResults) && i < scanner.Conf.FinalCount*2; i++ {
		//	fmt.Printf("排名 %d: [%s], 延迟: %v\n", i+1, finalResults[i].IP, finalResults[i].Latency)
		//}

		scanner.StatusMutex.Lock()
		if scanner.Status.WaitStop {
			defer scanner.StatusMutex.Unlock()
			scanner.Status.WaitStop = false
			return
		}
		scanner.StatusMutex.Unlock()

		//top := min(len(finalResults), max(scanner.Conf.FinalCount*2, 100))
		// 取前 outCount 名进行深度测速
		//fmt.Printf("\n--- 开始对 Top %v 进行下载测速，优选 %v 个结果 ---\n", top, scanner.Conf.FinalCount)
		fmt.Printf("\n--- 开始进行下载测速，优选 %v 个结果 ---\n", scanner.Conf.FinalCount)

		// 进行测速
		finalSorted := scanner.RunDeepTest(ctx, scanner.Conf.FinalCount, scanner.Conf.SniDomain, scanner.Conf.MinSpeed, finalResults, BridgeLogger)

		fmt.Println("\n✅ 优选后的 IP:")
		for i := 0; i < len(finalSorted); i++ {
			fmt.Printf("排名 %d: [%s], 延迟: %v  速度: %.2f MB/s\n", i+1, finalSorted[i].IP, finalSorted[i].Latency, finalSorted[i].DownloadMBs)
		}

		// 假设结果已经存储在 finalSorted 切片中
		if len(finalSorted) > 0 {
			// 只有当搜到的 IP 数量大于 0 时，才覆盖旧的 result.json
			if err := utils.SaveToCSV(scanner.Conf.OutPrefix+".csv", finalSorted); err != nil {
				fmt.Printf("保存 CSV 失败: %v\n", err)
			}
			utils.SaveToJSON(scanner.Conf.OutPrefix+".json", finalSorted)
			if scanner.Conf.AppendMode {
				err := utils.AppendToJSONFile(scanner.Conf.JsonPath, finalSorted)
				if err != nil {
					fmt.Printf("保存文件失败: %v\n", err)
				} else {
					fmt.Printf("\n结果已追加至: %s\n", scanner.Conf.JsonPath)
				}
			}
			fmt.Printf("\n结果已保存至 %s.csv 和 %s.json\n", scanner.Conf.OutPrefix, scanner.Conf.OutPrefix)
		} else {
			fmt.Println("\n本次未搜到优质 IP，保留旧的配置文件。")
		}

		fmt.Println("\n✅ 最终优选建议:")
		if len(finalSorted) > 0 {
			fmt.Printf("最佳 IP: [%s] | 预估带宽: %.2f MB/s\n", finalSorted[0].IP, finalSorted[0].DownloadMBs)
		}
		// 清理（CancelScan + 等待 keyDone）由函数开头的 defer 统一处理，此处无需显式调用
	},
}

// Execute 供 main.go 调用
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func init() {
	// 1. 扫描与连接设置
	rootCmd.Flags().StringVarP(&scanner.Conf.FilePath, "file", "f", "ip.txt", "包含 IP 段的文件路径")
	rootCmd.Flags().StringVarP(&scanner.Conf.SniDomain, "domain", "d", "speed.cloudflare.com/__down?bytes=100000000", `SNI 域名或测速下载链接
	在你的服务器网站上创建一个 100MB 的文件，并使用该文件的 URL 作为测速链接，确保域名已接入 Cloudflare 并开启 CDN 代理。
	生成命令: dd if=/dev/zero of=speedtest.zip bs=1M count=100。参数: -d 你的域名/speedtest.zip`)
	rootCmd.Flags().IntVarP(&scanner.Conf.NThreads, "threads", "n", 100, "并发协程数")
	rootCmd.Flags().IntVarP(&scanner.Conf.TestNum, "test-num", "t", 500, "每个 IP 段抽样测试的 IP 数量")

	// 2. 过滤阈值设置
	rootCmd.Flags().Int64VarP(&scanner.Conf.MinLatency, "latency", "l", 200, "最大允许延时 (ms)")
	rootCmd.Flags().Float64VarP(&scanner.Conf.MinSpeed, "speed", "s", 5.0, "最低下载速度 (MB/s)")
	rootCmd.Flags().IntVarP(&scanner.Conf.SpeedTimeout, "speed-timeout", "T", 5, "深度测速阶段每个 IP 的超时时间 (秒)")
	rootCmd.Flags().IntVarP(&scanner.Conf.ScanTimeout, "scan-timeout", "S", 2, "扫描阶段每个 IP 的超时时间 (秒，TCP 拨号 + TLS 握手)")
	rootCmd.Flags().IntVarP(&scanner.Conf.FinalCount, "out-num", "k", 10, "最终结果保留的数量")

	// 3. 输出与文件处理
	rootCmd.Flags().StringVarP(&scanner.Conf.OutPrefix, "out-put", "o", "result/result", "输出 CSV、JSON 文件的路径前缀")
	rootCmd.Flags().StringVarP(&scanner.Conf.JsonPath, "push-json", "p", "./okresult.json", "输出到指定 JSON 文件的路径 (追加模式)")
	rootCmd.Flags().BoolVarP(&scanner.Conf.AppendMode, "append", "a", false, "是否使用追加模式写入文件")
	rootCmd.Flags().BoolVarP(&scanner.Conf.DownloadV5, "downloadv5", "y", false, "是否下载 v2ray 定制版 v5-result")
	rootCmd.Flags().StringVar(&scanner.Conf.V5Tag, "v5-tag", "custom-build", "v5-result 下载的 release tag（可固定到具体版本以获得可复现的构建）")
	rootCmd.Flags().StringVar(&scanner.Conf.V5SHA256, "v5-sha256", "", "可选：固定 v5-result 可执行文件的 SHA256，下载后强制校验，不匹配则拒绝")

	// 4. 其他
	rootCmd.Flags().BoolVarP(&scanner.Conf.ShowVer, "version", "v", false, "显示版本号")
	//rootCmd.Flags().BoolVarP(&scanner.Conf.ShowWeb, "web", "w", false, "显示 Web GUI")
	rootCmd.Flags().StringVarP(&scanner.Conf.Wsconnet, "wsconnet", "w", "", "WS 路径, 如： /ws")
	rootCmd.Flags().BoolVarP(&scanner.Conf.ShouldRun, "run", "r", false, "正式开始运行扫描任务")

	// 如果你想修改默认的帮助信息展示，可以在这里微调
	rootCmd.Flags().SortFlags = false // 禁用按字母排序，改为按代码定义的顺序显示（更符合逻辑）
}

// 定义一个空的结构体，作为接口的载体
type rootLogger struct {
	Theme progressbar.Theme
}

// 让 testLogger 实现 WriteLog 方法
func (w rootLogger) WriteLog(msg string) {
	fmt.Print(msg)
}

func (w rootLogger) GetTheme() progressbar.Theme {
	return w.Theme
}

func (w rootLogger) GetColorCodes() bool {
	return true
}

var BridgeLogger = rootLogger{
	Theme: progressbar.Theme{
		Saucer:        "[green]=[reset]",
		SaucerHead:    "[cyan]>[reset]",
		SaucerPadding: " ",
		BarStart:      "[blue][[reset]",
		BarEnd:        "[blue]][reset]",
	},
}
