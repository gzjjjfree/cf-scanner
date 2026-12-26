package cmd

import (
	"context"
	"errors"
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
输出的结果文件可以当输入的 IP 列表文件进行精选
输出的 json 文件格式是 v2ray 改版 v5-result 读取 IP 池的格式`,
	Run: func(cmd *cobra.Command, args []string) {
		// 优先处理版本号逻辑（无需 ctx/键盘/信号处理，提前返回）。
		// 必须在 Check() 之前：版本号打印不需要清洗配置，否则用户只看
		// 版本号时也会被 Check() 的"输出路径无效/越界"等告警干扰。
		if conf.ShowVer {
			fmt.Printf("cf-scanner version %s\n", Version)
			return
		}

		conf.Check()

		// 创建扫描上下文；信号协程通过闭包捕获局部 cancel，
		// 无需全局 CancelScan，也不存在空指针窗口。
		ctx, cancel := context.WithCancel(context.Background())

		// Set up signal handlers for graceful shutdown.
		// SIGINT (Ctrl+C), SIGTERM (kill) and SIGHUP (terminal close) all cancel the
		// context instead of killing the process immediately, so the deferred
		// keyboard.Close() can execute and restore the terminal to normal mode.
		// Without this, SIGTERM/SIGHUP would leave the terminal in raw mode
		// (typing no longer echoed) because the process dies before cleanup.
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		go func() {
			// 首个信号：取消 ctx，进入优雅退出流程。
			// 第二个信号：优雅退出路径可能已卡死（如某 syscall 不返回），
			// 强制退出，避免进程无法被杀死（用户只需再按一次 Ctrl+C）。
			// 注意 os.Exit 会跳过 defer（键盘监听等清理不再执行），
			// 这是强制退出的有意取舍。
			// ctx.Done() 分支保证主流程正常结束时协程也能退出，不泄漏。
			select {
			case sig := <-sigChan:
				fmt.Printf("\n收到信号 %v，正在优雅退出...\n", sig)
				cancel()
				select {
				case <-sigChan:
					fmt.Println("\n再次收到信号，强制退出。")
					os.Exit(1)
				case <-ctx.Done():
				}
			case <-ctx.Done():
			}
		}()

		// 统一的清理出口：无论从哪个分支返回（正常结束、Ctrl+C、提前 return），
		// 都由这里取消扫描上下文并注销信号处理。键盘监听在扫描分支
		// （runScan）与 WS 检测分支（runWSCheck）内启动，其退出等待也由
		// 各自分支负责，避免终端残留原始模式。
		defer func() {
			cancel()             // 通知后台协程退出
			signal.Stop(sigChan) // 注销信号处理，避免 Run 返回后信号仍被捕获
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
			runScan(ctx, cancel, conf)
		}
	},
}

// runDownload 下载 v2ray 定制版 v5-result 可执行文件到可执行文件所在目录。
func runDownload(ctx context.Context, conf scanner.ScanConfig) {
	fmt.Printf("正在下载 v5-result (release tag: %s)\n", conf.V5Tag)
	targetURL, uerr := utils.GetDownloadURL("https://github.com/gzjjjfree/v5-result/releases/download", conf.V5Tag, "v5-result")
	if uerr != nil {
		fmt.Printf("❌ %v\n", uerr)
		return
	}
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
	fmt.Printf("下载目录在: %s\n", exeDir)

	// 3. 完整性校验：优先使用用户通过 --v5-sha256 固定的摘要，
	//    否则向 GitHub API 获取该 release 资产的官方 digest。
	//    fail-closed：两者都不可得时拒绝下载，避免仅靠 HTTPS 传输
	//    而无摘要校验的供应链风险残留。
	expectedSHA256 := conf.V5SHA256
	if expectedSHA256 == "" {
		if digest, derr := utils.FetchGitHubAssetDigest(ctx, "gzjjjfree/v5-result", conf.V5Tag, fileName); derr != nil {
			fmt.Printf("❌ 无法获取官方校验和 (%v)，且未指定 --v5-sha256，拒绝下载\n", derr)
			fmt.Println("请通过 --v5-sha256 <sha256> 显式提供该 release 资产的校验和后重试")
			return
		} else {
			expectedSHA256 = digest
			fmt.Printf("已获取官方 SHA256: %s\n", digest)
		}
	}

	if derr := utils.DownloadVerifiedExecutable(ctx, targetURL, fullPath, expectedSHA256, RootLogger); derr != nil {
		fmt.Printf("下载失败: %v\n", derr)
		return
	}
	fmt.Println(DownloadMsg)
}

// runWSCheck 检测已有结果文件中 WS 连接的可用性。
// ctx 是取消源：Ctrl+C 或 Esc 取消后 CheckWSConnections 立即停止检测，
// 进程不再空转跑完剩余 IP。cancel 传给键盘监听协程（与 runScan 相同的
// 退出顺序约定：先 cancel() 再等 <-keyDone，避免正常完成时闭环死锁）。
// 中断时已确认的部分仍会保存（可用 → .verified，不可用 → 黑名单），
// 未检测的 IP 被忽略，不得被误判为失效。
func runWSCheck(ctx context.Context, cancel context.CancelFunc, conf scanner.ScanConfig) {
	// Esc 键盘监听与 runScan 相同的生命周期：runWSCheck 返回前等待监听
	// 协程完全退出（keyboard.Close() 已执行），避免终端残留原始模式。
	keyDone := make(chan struct{})
	go listenForStopKey(ctx, cancel, keyDone, wsHint)
	defer func() {
		cancel()  // 先取消 ctx，解除 ListenForStopKey 的阻塞
		<-keyDone // 再等待监听协程完全退出
	}()

	fmt.Printf("正在检测 WS 连接可用性...\n")

	// 文件路径从用户输出配置派生，避免 -o/-p 自定义后仍读取默认文件导致结果错位：
	//   okPath   ← conf.JsonPath（okresult 类文件，默认 scanner.DefaultJsonPath）
	//   resultPath ← conf.OutPrefix + ".json"（扫描结果文件，默认 scanner.DefaultOutPrefix + ".json"）
	err := conf.CheckWSConnections(ctx, conf.SniDomain, conf.JsonPath, conf.OutPrefix+".json", RootLogger)

	switch {
	case err == nil:
		fmt.Printf("WS 连接检测完成！\n")
	case errors.Is(err, context.Canceled):
		// Ctrl+C/Esc 中断路径：CheckWSConnections 已保存已确认的部分
		// （可用 → .verified，不可用 → 黑名单），未检测的 IP 被忽略。
		fmt.Println("WS 检测已中断，已确认的部分结果已保存，未检测的 IP 已忽略。")
	default:
		fmt.Printf("检测过程中发生错误: %v\n", err)
	}
}

// runScan 执行完整扫描流程：IP 抽样 → 延迟扫描 → 深度测速 → 结果输出。
// cancel 传给键盘监听协程：按 Esc 时取消 ctx，使扫描/测速优雅停止。
func runScan(ctx context.Context, cancel context.CancelFunc, conf scanner.ScanConfig) {
	defer func() {
		scanner.StatusMutex.Lock()
		defer scanner.StatusMutex.Unlock()
		scanner.Status.WaitStop = false
	}()

	// Esc 键盘监听在扫描分支启动：下载/帮助等场景没有"停止扫描"语义，
	// 若也启动会打印误导性的操作提示。WS 检测分支（runWSCheck）自行
	// 启动监听（提示语为 wsHint），与此处互不影响。
	// runScan 返回前等待监听协程退出（keyboard.Close() 已执行完毕），
	// 避免终端残留原始模式。
	//
	// 注意退出顺序：ListenForStopKey 只在 ctx 取消或键盘事件到达时返回，
	// 而 Run 闭包的 defer cancel() 要等 runScan 返回后才执行。若此处只等
	// <-keyDone 而不先 cancel()，扫描正常完成（无 Esc、无信号）时会形成
	// 闭环死锁：runScan 阻塞在 <-keyDone，监听协程阻塞在 <-ctx.Done()/
	// <-events，两者互相等待。cancel() 幂等，Esc/信号路径不受影响。
	keyDone := make(chan struct{})
	go listenForStopKey(ctx, cancel, keyDone, scanHint)
	defer func() {
		cancel()  // 先取消 ctx，解除 ListenForStopKey 的阻塞
		<-keyDone // 再等待监听协程完全退出（keyboard.Close 已执行）
	}()

	// 打印启动参数预览（可选）
	fmt.Printf("🎯 开始扫描任务...\n")
	fmt.Printf("   [文件]: %s  [并发]: %d  [抽样]: %d/段  [目标]: %s\n", conf.FilePath, conf.NThreads, conf.TestNum, conf.SniDomain)
	if conf.IPv6FilePath != "" {
		fmt.Printf("   [IPv6]: %s\n", conf.IPv6FilePath)
	}
	fmt.Printf("   [过滤]: 延迟 <%dms, 最低下载速度 >%v, 保留的数量 %v, 扫描超时 %ds, 测速超时 %ds \n\n", conf.MaxLatency, conf.MinSpeed, conf.FinalCount, conf.ScanTimeout, conf.SpeedTimeout)

	scanner.StatusMutex.Lock()
	scanner.Status.WaitStop = false
	scanner.StatusMutex.Unlock()

	// 对 IP 段进行随机抽样。err 非 nil 表示读取/下载/黑名单等
	// 基础性失败（具体原因已由 ParseIP 通过 logger 输出），直接退出；
	// err 为 nil 但总数为 0 则是"文件为空/条目全部无效/全部被黑名单过滤"，
	// 两种情况的消息必须区分，避免误导。
	ipGroups, actualTaskCount, perr := utils.ParseIP(ctx, conf.FilePath, conf.TestNum, conf.IPListSHA256, RootLogger)
	if perr != nil {
		return
	}

	// 可选：--ipv6-file 追加 IPv6 地址列表，与 IPv4 列表合并扫描。
	// IPv6 列表解析失败（文件损坏/下载失败）时仅告警；
	// 合并后再统一判断总数：IPv4 不可用但 IPv6 有效时仍可继续扫描，
	// 两者都不可用才退出——IPv6 是用户显式追加的来源，既不单独否决
	// 任务，也不静默吞掉 IPv4 的失败（ParseIP 已经 logger 输出原因）。
	if v6File := conf.IPv6FilePath; v6File != "" {
		v6Groups, v6Count, v6err := utils.ParseIP6(ctx, v6File, conf.TestNum, conf.IPv6ListSHA256, RootLogger)
		switch {
		case v6err != nil:
			fmt.Printf("⚠️ IPv6 列表 [%s] 解析失败：%v\n", v6File, v6err)
		case v6Count > 0:
			ipGroups = append(ipGroups, v6Groups...)
			actualTaskCount += v6Count
			fmt.Printf("已追加 IPv6 列表 [%s]：%d 个 IP\n", v6File, v6Count)
		default:
			fmt.Printf("⚠️ IPv6 列表 [%s] 未解析出可扫描 IP\n", v6File)
		}
	}

	if actualTaskCount <= 0 {
		fmt.Println("没有可扫描的 IP（文件为空，或条目全部无效/被黑名单过滤），结束扫描！")
		return
	}

	// 扫描延迟（worker 数/域名/延迟阈值均在 conf 内，单一来源）
	finalResults := scanner.RunScanPool(ctx, conf, ipGroups, actualTaskCount, RootLogger)

	// 停止检查（Esc 或 Ctrl+C/SIGTERM 等信号取消 ctx）：扫描阶段只完成
	// 连通性/延迟筛选，尚未进行下载速度测试，因此中断后没有任何"下载速度
	// 正常"的节点可保存，明确告知用户后退出。必须在"没有 IP 通过测试"的
	// 诊断输出之前判断——否则用户主动中断会被误报为网络封锁等诊断结论。
	scanner.StatusMutex.Lock()
	stopped := scanner.Status.WaitStop
	scanner.Status.WaitStop = false
	scanner.StatusMutex.Unlock()
	if stopped || ctx.Err() != nil {
		if stopped {
			fmt.Println("\n🛑 检测到 Esc 停止信号，扫描已中断。")
		} else {
			fmt.Println("\n🛑 检测到停止信号，扫描已中断。")
		}
		fmt.Println("扫描阶段尚未进行下载速度测试，当前没有下载速度正常的节点结果可保存。")
		return
	}

	if len(finalResults) == 0 {
		fmt.Println("\n❌ 提示：没有任何 IP 通过第一阶段连通性/延迟测试！")
		fmt.Println("👉 如果您在移动网络下使用自定义域名（如 -d 域名），通常由以下原因导致：")
		fmt.Println("1. 移动网络运营商封锁或限制了直接对境外 Cloudflare Anycast IP 443 端口的 TCP 探测。")
		fmt.Println("2. 自定义域名（如 www.gzbao.top）未托管在 Cloudflare 并在后台开启 CDN 代理（橙色小云朵），导致 TLS 握手拒绝。")
		fmt.Println("建议：请尝试在 Wi-Fi 环境下测试，或确保自定义域名已正确接入 Cloudflare，或使用 VPN/代理工具辅助。")
	}

	// 取前 outCount 名进行深度测速
	fmt.Printf("\n--- 开始进行下载测速，优选 %v 个结果 ---\n", conf.FinalCount)

	// 进行测速（保留数量/域名/最低速率均在 conf 内，单一来源）
	finalSorted := scanner.RunDeepTest(ctx, conf, conf.FinalCount, finalResults, RootLogger)

	// 停止检查（Esc 或 Ctrl+C/SIGTERM 等信号取消 ctx）：RunDeepTest 返回的
	// 结果只包含已完成测速且速度达标的节点，中断时同样只保存这部分结果，
	// 与扫描阶段的"只保留速度正常节点"语义一致。ctx 已取消时 RunDeepTest
	// 立即返回 nil，若不在此拦截会误报"未搜到优质 IP"的正常结束结论。
	scanner.StatusMutex.Lock()
	stopped = scanner.Status.WaitStop
	scanner.Status.WaitStop = false
	scanner.StatusMutex.Unlock()
	if stopped || ctx.Err() != nil {
		if stopped {
			fmt.Println("\n🛑 检测到 Esc 停止信号，测速已中断，仅保存已完成测速且速度正常的节点。")
		} else {
			fmt.Println("\n🛑 检测到停止信号，测速已中断，仅保存已完成测速且速度正常的节点。")
		}
		stopped = true // 让下方空结果分支走"中断前未测得"而非"未搜到优质 IP"措辞
	}

	// 中断且无已完成节点时不打印"✅ 优选后的 IP:"空标题，避免与中断提示矛盾
	if !(stopped && len(finalSorted) == 0) {
		fmt.Println("\n✅ 优选后的 IP:")
		for i := 0; i < len(finalSorted); i++ {
			fmt.Printf("排名 %d: [%s], 延迟: %v  速度: %.2f MB/s\n", i+1, finalSorted[i].IP, finalSorted[i].Latency, finalSorted[i].DownloadMBs)
		}
	}

	// 假设结果已经存储在 finalSorted 切片中
	if len(finalSorted) > 0 {
		// 只有当搜到的 IP 数量大于 0 时，才覆盖旧的 result.json
		if err := utils.SaveToCSV(conf.OutPrefix+".csv", finalSorted); err != nil {
			fmt.Printf("保存 CSV 失败: %v\n", err)
		}
		if err := utils.SaveToJSON(conf.OutPrefix+".json", finalSorted); err != nil {
			fmt.Printf("保存 JSON 失败: %v\n", err)
		}
		if conf.AppendMode {
			err := utils.AppendToJSONFile(conf.JsonPath, finalSorted, RootLogger)
			if err != nil {
				fmt.Printf("保存文件失败: %v\n", err)
			} else {
				fmt.Printf("\n结果已追加至: %s\n", conf.JsonPath)
			}
		}
		fmt.Printf("\n结果已保存至 %s.csv 和 %s.json\n", conf.OutPrefix, conf.OutPrefix)
	} else {
		if stopped {
			fmt.Println("\n本次中断前未测得下载速度正常的节点，保留旧的配置文件。")
		} else {
			fmt.Println("\n本次未搜到优质 IP，保留旧的配置文件。")
		}
	}

	fmt.Println("\n✅ 最终优选建议:")
	if len(finalSorted) > 0 {
		fmt.Printf("最佳 IP: [%s] | 预估带宽: %.2f MB/s\n", finalSorted[0].IP, finalSorted[0].DownloadMBs)
	}
	// 键盘监听协程的退出（cancel + 等待 keyDone）由 runScan 开头的 defer 处理，
	// 此处无需显式调用。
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
	rootCmd.Flags().StringVarP(&conf.FilePath, "file", "f", "ip.txt", "包含 IP 段的文件路径")
	rootCmd.Flags().StringVar(&conf.IPv6FilePath, "ipv6-file", "", "可选：IPv6 地址列表文件路径（每行 IPv6 CIDR/单 IP，或 JSON），与 -f 列表合并扫描；文件不存在时自动下载 Cloudflare IPv6 列表 (ips-v6)")
	rootCmd.Flags().StringVarP(&conf.SniDomain, "domain", "d", "speed.cloudflare.com/__down?bytes=100000000", `SNI 域名或测速下载链接
	在你的服务器网站上创建一个 100MB 的文件，并使用该文件的 URL 作为测速链接，确保域名已接入 Cloudflare 并开启 CDN 代理。
	生成命令: dd if=/dev/zero of=speedtest.zip bs=1M count=100。参数: -d 你的域名/speedtest.zip`)
	rootCmd.Flags().IntVarP(&conf.NThreads, "threads", "n", 100, "并发协程数")
	rootCmd.Flags().IntVarP(&conf.TestNum, "test-num", "t", 500, "每个 IP 段抽样测试的 IP 数量")

	// 2. 过滤阈值设置
	rootCmd.Flags().Int64VarP(&conf.MaxLatency, "latency", "l", 200, "最大允许延时 (ms)")
	rootCmd.Flags().Float64VarP(&conf.MinSpeed, "speed", "s", 5.0, "最低下载速度 (MB/s)")
	rootCmd.Flags().IntVarP(&conf.SpeedTimeout, "speed-timeout", "T", 5, "深度测速阶段每个 IP 的超时时间 (秒)。注意：每个 IP 最多下载 10MB 采样数据，总流量约为 保留数量(--out-num) × 10MB")
	rootCmd.Flags().IntVarP(&conf.ScanTimeout, "scan-timeout", "S", 2, "扫描阶段每个 IP 的超时时间 (秒，TCP 拨号 + TLS 握手)")
	rootCmd.Flags().IntVarP(&conf.FinalCount, "out-num", "k", 10, "最终结果保留的数量")

	// 3. 输出与文件处理
	rootCmd.Flags().StringVarP(&conf.OutPrefix, "out-put", "o", scanner.DefaultOutPrefix, "输出 CSV、JSON 文件的路径前缀")
	rootCmd.Flags().StringVarP(&conf.JsonPath, "push-json", "p", scanner.DefaultJsonPath, "输出到指定 JSON 文件的路径 (追加模式)")
	rootCmd.Flags().BoolVarP(&conf.AppendMode, "append", "a", false, "是否使用追加模式写入文件")
	rootCmd.Flags().BoolVarP(&conf.DownloadV5, "downloadv5", "y", false, "是否下载 v2ray 定制版 v5-result")
	rootCmd.Flags().StringVar(&conf.V5Tag, "v5-tag", "custom-build", "v5-result 下载的 release tag（可固定到具体版本以获得可复现的构建）")
	rootCmd.Flags().StringVar(&conf.V5SHA256, "v5-sha256", "", "固定 v5-result 可执行文件的 SHA256，下载后强制校验，不匹配则拒绝；未提供时尝试从 GitHub API 获取官方 digest，API 不可达则拒绝下载")
	rootCmd.Flags().StringVar(&conf.IPListSHA256, "ip-list-sha256", "", "可选：固定自动下载 Cloudflare IP 列表的 SHA256（hex，支持 sha256: 前缀），下载后强制校验，不匹配则拒绝新下载")
	rootCmd.Flags().StringVar(&conf.IPv6ListSHA256, "ipv6-list-sha256", "", "可选：固定自动下载 Cloudflare IPv6 列表的 SHA256（hex，支持 sha256: 前缀），下载后强制校验，不匹配则拒绝新下载")

	// 4. 其他
	rootCmd.Flags().BoolVarP(&conf.ShowVer, "version", "v", false, "显示版本号")
	rootCmd.Flags().StringVarP(&conf.WsConnect, "wsconnect", "w", "", "WS 路径, 如： /ws")
	rootCmd.Flags().BoolVarP(&conf.ShouldRun, "run", "r", false, "正式开始运行扫描任务")

	// 如果你想修改默认的帮助信息展示，可以在这里微调
	rootCmd.Flags().SortFlags = false // 禁用按字母排序，改为按代码定义的顺序显示（更符合逻辑）
}

// 定义一个空的结构体，作为接口的载体
type rootLogger struct {
	Theme progressbar.Theme
}

// 让 rootLogger 实现 WriteLog 方法
func (w rootLogger) WriteLog(msg string) {
	fmt.Print(msg)
}

func (w rootLogger) GetTheme() progressbar.Theme {
	return w.Theme
}

func (w rootLogger) GetColorCodes() bool {
	return true
}

// RootLogger 是 cmd 包的前端日志器（带 ANSI 颜色码），
// 供 ParseIP/RunScanPool/RunDeepTest/DownloadVerifiedExecutable 等使用。
var RootLogger = rootLogger{
	Theme: progressbar.Theme{
		Saucer:        "[green]=[reset]",
		SaucerHead:    "[cyan]>[reset]",
		SaucerPadding: " ",
		BarStart:      "[blue][[reset]",
		BarEnd:        "[blue]][reset]",
	},
}
