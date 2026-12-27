package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/gzjjjfree/cf-scanner/v2/internal/fileutil"
	"github.com/gzjjjfree/cf-scanner/v2/scanner"
	"github.com/spf13/cobra"
)

// 定义一个全局变量，初始为空。编译时 GitHub Actions 会把版本号注入到这里。
var Version = "dev-build"

// conf 是 CLI 的扫描配置：cobra flag 在 init() 中直接绑定到它的字段，
// Run 里 Check() 钳制/清洗后按值传入各执行函数（runDownload/runWSCheck/runScan
// 及 scanner.RunScanPool/RunDeepTest），运行期只读，无并发写入方，无需锁。
var conf scanner.ScanConfig

// listenForStopKey 是键盘监听入口，默认指向 scanner.ListenForStopKey；
// 抽成包级变量供测试注入 fake 实现，覆盖 runScan/runWSCheck 的退出路径
// （真实键盘库在非 TTY 环境下会直接报错返回，掩盖退出顺序问题）。
var listenForStopKey = scanner.ListenForStopKey

// 键盘监听的操作提示语（按分支定制语义，避免互相误导）：
//
//	scanHint：扫描分支——Esc 停止后可保存已测速达标的节点；
//	wsHint：WS 检测分支——Esc 仅中断检测，无结果可保存。
const (
	scanHint = "按 [Esc] 键可停止并保存下载速度正常的节点结果，按 [Ctrl+C] 也可优雅退出。"
	wsHint   = "按 [Esc] 键可中断 WS 检测，按 [Ctrl+C] 也可优雅退出。"
)

var rootCmd = &cobra.Command{
	Use:   "cf-scanner",
	Short: "高性能 Cloudflare IP 优选工具",
	Long: `🚀 Cloudflare IP Scanner (Cli 版)
 能够快速扫描 IP 段，根据延迟和下载速度筛选出最优质的 Cloudflare 节点。
 IP 列表来源：-f 指定 IPv4 文件，--ipv6-file 指定 IPv6 文件，两者合并扫描；
 仅指定其中一个时只扫描该协议；两者都未指定时自动下载 Cloudflare 官方
 IPv4+IPv6 列表（ip.txt / ips-v6.txt）合并扫描。
 输出的结果文件可以当输入的 IP 列表文件进行精选
 输出的 json 文件格式是 v2ray 改版 v5-result 读取 IP 池的格式
 扫描过程中按 [Esc] 可停止并保存已测速达标的节点，[Ctrl+C] 优雅退出`,
	Run: func(cmd *cobra.Command, args []string) {
		// 优先处理版本号逻辑（无需 ctx/键盘/信号处理，提前返回）。
		// 必须在 Check() 之前：版本号打印不需要清洗配置，否则用户只看
		// 版本号时也会被 Check() 的"路径无效/越界"等告警干扰。
		if conf.ShowVer {
			fmt.Printf("cf-scanner version %s\n", Version)
			return
		}

		// Check 钳制/清洗配置，告警以列表返回（scanner 包不直接写 os.Stderr，
		// 保持分层：嵌入式调用方可捕获/重定向/忽略），CLI 层统一经 printErr
		// 写 stderr：stdout 承载正常输出，stderr 承载错误，`2>err.log` 可捕获。
		for _, warn := range conf.Check() {
			printErr("%s", warn)
		}

		// 平台能力提示：Windows 无跨进程文件锁（flock 不可用，见
		// fileutil.LockSupported），多实例并发写 notwork.json/okresult.json
		// 可能互相覆盖更新。明确限制并发实例，启动时提示用户。
		if !fileutil.LockSupported {
			printErr("⚠️ 当前平台不支持跨进程文件锁，请避免同时运行多个 cf-scanner 实例\n")
		}

		// 创建扫描上下文；信号协程通过闭包捕获局部 cancel，
		// 无需全局 CancelScan，也不存在空指针窗口。
		ctx, cancel := context.WithCancel(context.Background())

		// Set up signal handlers for graceful shutdown.
		// SIGINT (Ctrl+C), SIGTERM (kill) and SIGHUP (terminal close) all cancel the
		// context instead of killing the process immediately, so the deferred
		// keyboard.Close() can execute and restore the terminal to normal mode.
		// Without this, SIGTERM/SIGHUP would leave the terminal in raw mode
		// (typing no longer echoed) because the process dies before cleanup.
		// 缓冲 2：连续快速双信号时第二个信号不会因缓冲满被 signal.Notify
		// 丢弃，保证"第二次信号强制退出"安全网在极端卡死场景下必然生效。
		sigChan := make(chan os.Signal, 2)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		// mainDone 由下方 defer 关闭：主流程（含优雅退出清理）结束时通知信号
		// 协程退出，避免泄漏。必须与 ctx 取消解耦——cancel() 后 ctx.Done()
		// 立即就绪，若信号协程以 ctx.Done() 作为退出条件，会在首个信号后
		// 马上退出，导致"第二个信号强制退出"的安全网永远不生效。
		mainDone := make(chan struct{})
		go func() {
			gotSignal := false
			for {
				select {
				case <-mainDone:
					return
				case sig := <-sigChan:
					// 首个信号：取消 ctx，进入优雅退出流程。
					// 第二个信号：优雅退出路径可能已卡死（如某 syscall 不返回），
					// 强制退出，避免进程无法被杀死（用户只需再按一次 Ctrl+C）。
					// 注意 os.Exit 会跳过 defer（键盘监听等清理不再执行），
					// 这是强制退出的有意取舍。
					if gotSignal {
						printErr("\n再次收到信号，强制退出。\n")
						os.Exit(1)
					}
					gotSignal = true
					fmt.Printf("\n收到信号 %v，正在优雅退出...\n", sig)
					cancel()
				}
			}
		}()

		// 统一的清理出口：无论从哪个分支返回（正常结束、Ctrl+C、提前 return），
		// 都由这里取消扫描上下文并注销信号处理。键盘监听在扫描分支
		// （runScan）与 WS 检测分支（runWSCheck）内启动，其退出等待也由
		// 各自分支负责，避免终端残留原始模式。
		defer func() {
			cancel()             // 通知后台协程退出
			signal.Stop(sigChan) // 注销信号处理，避免 Run 返回后信号仍被捕获
			close(mainDone)      // 通知信号协程退出（与 ctx 取消解耦，见上方注释）
		}()

		// 按优先级分发到各子命令：下载 > WS 检测 > 帮助 > 扫描
		switch {
		case conf.DownloadV5:
			runDownload(ctx, conf)
		case !conf.ShouldRun && conf.WsConnect != "":
			runWSCheck(ctx, cancel, conf)
		case !conf.ShouldRun:
			// 如果用户没传 --run，则打印帮助并退出
			cmd.Help()
		default:
			runScan(ctx, cancel, conf, resolveScanSources(cmd, conf))
		}
	},
}

// Execute 供 main.go 调用。
// cobra 默认已把错误打印到 stderr（"Error: ..."），此处不再重复打印，
// 仅以非零码退出；SilenceUsage 在 init() 中设置，避免运行期错误附带
// 整段 usage 噪音（flag 解析错误仍由 cobra 提示）。
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func init() {
	// 1. 扫描与连接设置
	rootCmd.Flags().StringVarP(&conf.FilePath, "file", "f", scanner.DefaultFilePath, "IPv4 IP 列表文件路径：每行一个 CIDR/单 IP（IPv4 与 IPv6 可混排），或 JSON 数组格式；文件不存在或读取失败时自动下载 Cloudflare 官方 IPv4 列表 (ips-v4) 覆盖到该路径后重新读取。与 --ipv6-file 的组合：两者都指定→合并扫描；仅指定 -f→仅扫描 IPv4；两者都未指定→自动下载官方 IPv4+IPv6 列表合并扫描（路径限制在工作目录内，非法/越界时回退默认值）")
	rootCmd.Flags().StringVar(&conf.IPv6FilePath, "ipv6-file", "", "IPv6 列表文件路径（每行 IPv6 CIDR/单 IP，或 JSON）：指定后仅扫描该 IPv6 列表（不再扫描 IPv4 默认列表）；文件不存在或读取失败时自动下载 Cloudflare 官方 IPv6 列表 (ips-v6) 覆盖到该路径后重新读取（路径限制在工作目录内，非法/越界时回退默认值）")
	rootCmd.Flags().StringVarP(&conf.SniDomain, "domain", "d", scanner.DefaultSniDomain, `SNI 域名或测速下载链接
	在你的服务器网站上创建一个 100MB 的文件，并使用该文件的 URL 作为测速链接，确保域名已接入 Cloudflare 并开启 CDN 代理。
	生成命令: dd if=/dev/zero of=speedtest.zip bs=1M count=100。参数: -d 你的域名/speedtest.zip`)
	rootCmd.Flags().IntVarP(&conf.NThreads, "threads", "n", 100, "并发协程数")
	rootCmd.Flags().IntVarP(&conf.TestNum, "test-num", "t", 500, "每个 IP 段抽样测试的 IP 数量")

	// 2. 过滤阈值设置
	rootCmd.Flags().Int64VarP(&conf.MaxLatency, "latency", "l", 200, "最大允许延时 (ms)")
	rootCmd.Flags().Float64VarP(&conf.MinSpeed, "speed", "s", 5.0, "最低下载速度 (MB/s)")
	rootCmd.Flags().IntVarP(&conf.SpeedTimeout, "speed-timeout", "T", 5, "深度测速阶段每个 IP 的超时时间 (秒)。注意：每个 IP 最多下载 10MB 采样数据，总流量约为 保留数量(--out-num) × 10MB")
	rootCmd.Flags().IntVarP(&conf.ScanTimeout, "scan-timeout", "S", 2, "扫描阶段每个 IP 的超时时间 (秒)。注意：TCP 拨号与 TLS 握手各自独立计时，单 IP 最坏耗时约为该值的 2 倍")
	rootCmd.Flags().IntVarP(&conf.FinalCount, "out-num", "k", 10, "最终结果保留的数量")
	rootCmd.Flags().StringVar(&conf.BlacklistPath, "blacklist-path", "", "启用黑名单功能并指定黑名单文件路径（如 notwork.json）：扫描时过滤其中已标记失效的 IP，检测失败也写入该文件；不指定则黑名单功能关闭（默认）")

	// 3. 输出与文件处理
	rootCmd.Flags().StringVarP(&conf.OutPrefix, "output", "o", scanner.DefaultOutPrefix, "输出文件的路径前缀：实际生成 前缀.csv 与 前缀.json 两个文件（目录不存在时自动创建）")
	rootCmd.Flags().StringVarP(&conf.JsonPath, "push-json", "p", scanner.DefaultJsonPath, "追加输出 JSON 文件的路径：仅指定 --append 时写入（按 address 去重追加）；同时作为 WS 检测的输入文件之一（检测其中地址的 WS 可用性）")
	rootCmd.Flags().BoolVarP(&conf.AppendMode, "append", "a", false, "是否将扫描结果追加写入 --push-json 指定的文件")
	rootCmd.Flags().BoolVarP(&conf.DownloadV5, "downloadv5", "y", false, "是否下载 v2ray 定制版 v5-result")
	rootCmd.Flags().StringVar(&conf.V5Tag, "v5-tag", "custom-build", "v5-result 下载的 release tag（可固定到具体版本以获得可复现的构建）")
	rootCmd.Flags().StringVar(&conf.V5SHA256, "v5-sha256", "", "固定 v5-result 可执行文件的 SHA256，下载后强制校验，不匹配则拒绝；未提供时尝试从 GitHub API 获取官方 digest，API 不可达则拒绝下载")
	rootCmd.Flags().StringVar(&conf.IPListSHA256, "ip-list-sha256", "", "可选：固定自动下载 Cloudflare IP 列表的 SHA256（hex，支持 sha256: 前缀），下载后强制校验，不匹配则拒绝新下载")
	rootCmd.Flags().StringVar(&conf.IPv6ListSHA256, "ipv6-list-sha256", "", "可选：固定自动下载 Cloudflare IPv6 列表的 SHA256（hex，支持 sha256: 前缀），下载后强制校验，不匹配则拒绝新下载")

	// 4. 其他
	rootCmd.Flags().BoolVarP(&conf.ShowVer, "version", "v", false, "显示版本号")
	rootCmd.Flags().StringVarP(&conf.WsConnect, "wsconnect", "w", "", "WS 路径, 如： /ws。指定且不传 -r 时，对已有结果文件执行 WS 可用性检测：可用/不可用 IP 输出日志，检测失败的 IP 写入黑名单文件（需 --blacklist-path）")
	rootCmd.Flags().BoolVarP(&conf.ShouldRun, "run", "r", false, "正式开始运行扫描任务（IP 抽样 → 连通性扫描 → 下载测速 → 输出结果）")

	// 如果你想修改默认的帮助信息展示，可以在这里微调
	rootCmd.Flags().SortFlags = false // 禁用按字母排序，改为按代码定义的顺序显示（更符合逻辑）

	// 自定义 Flags 帮助渲染：说明文本换行时续行与说明列（第一个字）对齐，
	// 并按显示宽度（CJK 全角算 2 列）计算，避免 pflag 默认按字节宽度错位。
	// cobra 无 SetFlagUsageFunc，通过自定义 UsageFunc 替换 Flags 段的渲染。
	rootCmd.SetUsageFunc(func(c *cobra.Command) error {
		return writeUsage(c)
	})

	// 运行期错误（Run 内部返回）不应附带整段 usage 噪音；
	// flag 解析错误仍由 cobra 打印 "Error: ..." 提示（SilenceErrors 保持 false）。
	rootCmd.SilenceUsage = true
}
