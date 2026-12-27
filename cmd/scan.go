package cmd

import (
	"context"
	"fmt"

	"github.com/gzjjjfree/cf-scanner/v2/scanner"
	"github.com/gzjjjfree/cf-scanner/v2/utils"
	"github.com/spf13/cobra"
)

// scanSourcePlan 描述本次扫描要读取的 IP 列表来源。-f/--file（IPv4）与
// --ipv6-file（IPv6）的组合语义（由 resolveScanSources 解析）：
//
//  1. 两者都指定：各自读取对应文件并合并扫描；文件不存在时各自自动下载
//     对应的官方列表（ips-v4 / ips-v6）到该路径；
//  2. 仅指定其中一个：仅扫描该协议的列表，另一协议不扫描、不下载；
//  3. 两者都未指定：自动下载官方 IPv4+IPv6 列表（ip.txt / ips-v6.txt），
//     合并后扫描。
type scanSourcePlan struct {
	scanV4 bool   // 是否扫描 IPv4 列表
	v4Path string // IPv4 列表文件路径（文件不存在时自动下载）
	scanV6 bool   // 是否扫描 IPv6 列表
	v6Path string // IPv6 列表文件路径（文件不存在时自动下载）
}

// resolveScanSources 从 CLI flag 解析出本次扫描的 IP 列表来源计划。
//
// -f 有默认值（ip.txt），conf.FilePath 恒非空，无法用"是否为空"判断
// 用户是否显式指定，必须经 cmd.Flags().Changed("file") 判定；
// --ipv6-file 默认为空串，非空即用户显式指定（Check() 已对其做路径清洗，
// 非法/越界时回退 DefaultIPv6FilePath，此处拿到的总是可用路径）。
func resolveScanSources(cmd *cobra.Command, conf scanner.ScanConfig) scanSourcePlan {
	v4Explicit := cmd.Flags().Changed("file")
	v6Explicit := conf.IPv6FilePath != ""

	plan := scanSourcePlan{
		scanV4: v4Explicit,
		v4Path: conf.FilePath, // Check() 已回填/清洗，恒为工作目录内的有效路径
		scanV6: v6Explicit,
		v6Path: conf.IPv6FilePath,
	}
	if !v4Explicit && !v6Explicit {
		// 场景 3：两者都未指定——自动下载官方 IPv4+IPv6 列表合并扫描。
		// v4Path 即 flag 默认值 ip.txt；IPv6 回退到 DefaultIPv6FilePath，
		// ParseIP/ParseIP6 会在文件不存在时自动下载对应官方列表到该路径。
		plan.scanV4 = true
		plan.scanV6 = true
		plan.v6Path = scanner.DefaultIPv6FilePath
	}
	return plan
}

// runScan 执行完整扫描流程：IP 抽样 → 连通性扫描 → 深度测速 → 结果输出。
// plan 是要扫描的 IP 列表来源（见 scanSourcePlan/resolveScanSources，由
// CLI 层从 -f/--ipv6-file 解析）：决定扫描哪些协议、各自读取哪个文件。
// cancel 传给键盘监听协程：按 Esc 时取消 ctx，使扫描/测速优雅停止。
// stopper 协调 Esc 停止标志：监听协程置位、本函数在阶段边界 Take() 读取，
// 每次扫描独立创建，无跨调用状态残留（取代旧的全局 Status/StatusMutex）。
func runScan(ctx context.Context, cancel context.CancelFunc, conf scanner.ScanConfig, plan scanSourcePlan) {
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
	stopper := scanner.NewStopper()
	keyDone := make(chan struct{})
	go listenForStopKey(ctx, cancel, keyDone, scanHint, stopper)
	defer func() {
		cancel()  // 先取消 ctx，解除 ListenForStopKey 的阻塞
		<-keyDone // 再等待监听协程完全退出（keyboard.Close 已执行）
	}()

	// 打印启动参数预览：按来源计划列出实际参与扫描的协议文件
	// （仅传 --ipv6-file 时不打印 IPv4，避免误导用户以为默认 ip.txt 也在扫描）
	fmt.Println("🎯 开始扫描任务...")
	if plan.scanV4 {
		fmt.Printf("   [IPv4 文件]: %s\n", plan.v4Path)
	}
	if plan.scanV6 {
		fmt.Printf("   [IPv6 文件]: %s\n", plan.v6Path)
	}
	fmt.Printf("   [并发]: %d  [抽样]: %d/段  [目标]: %s\n", conf.NThreads, conf.TestNum, conf.SniDomain)
	fmt.Printf("   [过滤]: 延迟 <%dms, 最低下载速度 >%v, 保留的数量 %v, 扫描超时 %ds, 测速超时 %ds \n\n", conf.MaxLatency, conf.MinSpeed, conf.FinalCount, conf.ScanTimeout, conf.SpeedTimeout)
	if conf.BlacklistPath != "" {
		fmt.Printf("   [黑名单]: %s（读取过滤 + 失败写入）\n\n", conf.BlacklistPath)
	}

	// 按来源计划加载各协议 IP 列表（文件不存在时 ParseIP/ParseIP6 内部
	// 自动下载对应官方列表）。err 非 nil 表示读取/下载/黑名单等基础性失败
	// （具体原因已由 ParseIP/ParseIP6 通过 logger 输出）：此处不立即退出，
	// 仅告警后继续尝试另一来源——合并后在下方统一判断总数。
	// 异常语义按启用来源数区分：
	//   - 双来源（场景 1/3）：一个失败仅告警，另一个有效仍可继续扫描，
	//     两者都拿不到可扫描 IP 才退出；
	//   - 单来源（场景 2）：该来源失败/为空时总数为 0，走下方同一退出路径。
	var ipGroups [][]string
	var actualTaskCount int
	var v4Err, v6Err error

	if plan.scanV4 {
		groups, count, err := utils.ParseIP(ctx, plan.v4Path, conf.TestNum, conf.IPListSHA256, conf.BlacklistPath, cliLogger)
		v4Err = err
		switch {
		case err != nil:
			printErr("⚠️ IPv4 列表 [%s] 解析失败：%v\n", plan.v4Path, err)
		case count > 0:
			ipGroups = append(ipGroups, groups...)
			actualTaskCount += count
		default:
			printErr("⚠️ IPv4 列表 [%s] 未解析出可扫描 IP\n", plan.v4Path)
		}
	}

	if plan.scanV6 {
		groups, count, err := utils.ParseIP6(ctx, plan.v6Path, conf.TestNum, conf.IPv6ListSHA256, conf.BlacklistPath, cliLogger)
		v6Err = err
		switch {
		case err != nil:
			printErr("⚠️ IPv6 列表 [%s] 解析失败：%v\n", plan.v6Path, err)
		case count > 0:
			ipGroups = append(ipGroups, groups...)
			actualTaskCount += count
		default:
			printErr("⚠️ IPv6 列表 [%s] 未解析出可扫描 IP\n", plan.v6Path)
		}
	}

	if actualTaskCount <= 0 {
		switch {
		case v4Err != nil || v6Err != nil:
			// 至少一个来源发生读取/下载/黑名单等基础性失败，且未获得任何
			// 可扫描 IP（具体原因已由 ParseIP/ParseIP6 通过 logger 输出）
			fmt.Println("IP 列表解析失败，结束扫描！（具体原因见上方日志）")
		case conf.BlacklistPath != "":
			fmt.Println("没有可扫描的 IP（文件为空，或条目全部无效/被黑名单过滤），结束扫描！")
		default:
			fmt.Println("没有可扫描的 IP（文件为空，或条目全部无效），结束扫描！")
		}
		return
	}

	// 扫描延迟（worker 数/域名/延迟阈值均在 conf 内，单一来源）：
	// 握手成功且延迟达标的 IP 才保留进入深度测速
	finalResults, serr := scanner.RunScanPool(ctx, conf, ipGroups, actualTaskCount, cliLogger)
	if serr != nil {
		// 无效测试地址等基础性失败终止：原因已由 RunScanPool 通过 logger 输出。
		// 必须在此返回，不得落入下方"没有任何 IP 通过测试"的诊断分支——
		// 否则会把无效域名误报为移动网络封锁/CDN 未开启等误导性结论。
		return
	}

	// 停止检查（Esc 或 Ctrl+C/SIGTERM 等信号取消 ctx）：扫描阶段只完成
	// 连通性/延迟筛选，尚未进行下载速度测试，因此中断后没有任何"下载速度
	// 正常"的节点可保存，明确告知用户后退出。必须在"没有 IP 通过测试"的
	// 诊断输出之前判断——否则用户主动中断会被误报为网络封锁等诊断结论。
	stopped := stopper.Take()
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
	finalSorted := scanner.RunDeepTest(ctx, conf, conf.FinalCount, finalResults, cliLogger)

	// 停止检查（Esc 或 Ctrl+C/SIGTERM 等信号取消 ctx）：RunDeepTest 返回的
	// 结果只包含已完成测速且速度达标的节点，中断时同样只保存这部分结果，
	// 与扫描阶段的"只保留速度正常节点"语义一致。ctx 已取消时 RunDeepTest
	// 立即返回 nil，若不在此拦截会误报"未搜到优质 IP"的正常结束结论。
	stopped = stopper.Take()
	if stopped || ctx.Err() != nil {
		if stopped {
			fmt.Println("\n🛑 检测到 Esc 停止信号，测速已中断，仅保存已完成测速且速度正常的节点。")
		} else {
			fmt.Println("\n🛑 检测到停止信号，测速已中断，仅保存已完成测速且速度正常的节点。")
		}
		stopped = true // 让下方空结果分支走"中断前未测得"而非"未搜到优质 IP"措辞
	}

	// 仅在有结果时打印"✅ 优选后的 IP:"标题与列表：
	// 中断且无已完成节点、或正常结束但无优质 IP 时，都不打印空标题，
	// 避免与下方"未测得/未搜到"的提示矛盾。
	if len(finalSorted) > 0 {
		fmt.Println("\n✅ 优选后的 IP:")
		for i := range finalSorted {
			fmt.Printf("排名 %d: [%s], 延迟: %v  速度: %.2f MB/s\n", i+1, finalSorted[i].IP, finalSorted[i].Latency, finalSorted[i].DownloadMBs)
		}
	}

	if len(finalSorted) > 0 {
		// 只有当搜到的 IP 数量大于 0 时，才覆盖旧的 result.json
		csvOK := true
		if err := utils.SaveToCSV(conf.OutPrefix+".csv", finalSorted); err != nil {
			printErr("保存 CSV 失败: %v\n", err)
			csvOK = false
		}
		jsonOK := true
		if err := utils.SaveToJSON(conf.OutPrefix+".json", finalSorted); err != nil {
			printErr("保存 JSON 失败: %v\n", err)
			jsonOK = false
		}
		if conf.AppendMode {
			err := utils.AppendToJSONFile(conf.JsonPath, finalSorted, cliLogger)
			if err != nil {
				printErr("保存文件失败: %v\n", err)
			} else {
				fmt.Printf("\n结果已追加至: %s\n", conf.JsonPath)
			}
		}
		// 两个结果文件都保存成功才打印成功提示：磁盘满/权限不足等失败已经
		// printErr 输出到 stderr，若无条件在 stdout 打印"已保存"，用户会看到
		// 自相矛盾的输出（stderr 报错 + stdout 报成功）；失败时明确提示。
		if csvOK && jsonOK {
			fmt.Printf("\n结果已保存至 %s.csv 和 %s.json\n", conf.OutPrefix, conf.OutPrefix)
		} else {
			printErr("部分结果未保存，请检查上方错误信息\n")
		}
	} else {
		if stopped {
			fmt.Println("\n本次中断前未测得下载速度正常的节点，保留旧的配置文件。")
		} else {
			fmt.Println("\n本次未搜到优质 IP，保留旧的配置文件。")
		}
	}

	// 与上方"✅ 优选后的 IP:"标题同条件：仅在有结果时打印建议标题，
	// 避免空结果时"✅ 最终优选建议:"与"未搜到优质 IP"自相矛盾。
	if len(finalSorted) > 0 {
		fmt.Println("\n✅ 最终优选建议:")
		fmt.Printf("最佳 IP: [%s] | 预估带宽: %.2f MB/s\n", finalSorted[0].IP, finalSorted[0].DownloadMBs)
	}
	// 键盘监听协程的退出（cancel + 等待 keyDone）由 runScan 开头的 defer 处理，
	// 此处无需显式调用。
}
