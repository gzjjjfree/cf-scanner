package scanner

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gzjjjfree/cf-scanner/v2/internal/logwriter"
	"github.com/gzjjjfree/cf-scanner/v2/internal/types"
	"github.com/schollz/progressbar/v3"
)

// scanQueueBuffer / resultsBuffer 是扫描阶段任务与结果 channel 的缓冲区大小：
// 缓冲让投放协程与 worker 解耦（worker 忙时投放可暂存任务），200 在内存
// 占用（每条仅一个 IP 字符串/一个小结构体）与吞吐之间取得平衡。
const (
	scanQueueBuffer = 200
	resultsBuffer   = 200
)

// ProgressUI 是进度条 UI 配置接口（主题与颜色码开关）。
// 定义在唯一消费方 scanner 包（RunScanPool/RunDeepTest 构建进度条），
// 使 internal/types 的领域接口（types.Logger）不依赖具体进度条库；
// 未来更换进度条库只需改本接口与 cmd 侧实现，其余调用点不受影响。
type ProgressUI interface {
	GetTheme() progressbar.Theme // 获取进度条主题
	GetColorCodes() bool         // 是否启用 ANSI 颜色码
}

// ProgressLogger 是日志 + 进度条 UI 配置的组合接口，仅供构建进度条的
// RunScanPool/RunDeepTest 使用。cmd 层的 rootLogger 同时实现
// types.Logger 与 ProgressUI，单实例即满足本接口（由 cmd 层组合传入）；
// 纯日志场景（utils、scanner 其余函数）只需 types.Logger。
type ProgressLogger interface {
	types.Logger
	ProgressUI
}

// RunScanPool 启动并发扫描。conf 为启动阶段构建好的只读配置（按值传入），
// 运行期不再修改，无需锁保护。worker 数/目标域名/延迟阈值直接取自
// conf.NThreads/conf.SniDomain/conf.MaxLatency，不再重复传参（避免两个真相来源漂移）；
// total 为待扫描 IP 总数，由调用方统计（仅用于进度条）。
//
// error 非 nil 表示测试地址非法等基础性失败（原因已通过 logger 输出），
// 此时返回 nil 结果——调用方必须据此终止，不得把"无效域名终止"误报为
// "没有 IP 通过测试"之类的网络诊断结论。error 为 nil 且结果为空才是
// "所有 IP 均未通过连通性/延迟测试"。
//
// 结果保留策略：只保留握手成功且延迟达标的 IP（IsSuccess=true）进入
// 深度测速；不连通与延迟超标的 IP 均不保留（Connected 字段仅用于区分
// 失败原因，不参与收集）。
func RunScanPool(ctx context.Context, conf ScanConfig, ipGroups [][]string, total int, l ProgressLogger) ([]types.FinalResult, error) {
	// 兜底：RunScanPool 是导出 API，直接调用方可能未经 Check() 钳制。
	// NThreads <= 0 时不会启动任何 worker，投放协程填满缓冲后永久阻塞在
	// jobs <- ip，导致 goroutine 泄漏且返回空结果无任何报错。
	// 兜底为 Check 的默认值 100 并告警（conf 按值传入，修改不影响调用方）。
	if conf.NThreads <= 0 {
		l.WriteLog(fmt.Sprintf("⚠️ 并发协程数 %d 无效，已使用默认值 100\n", conf.NThreads))
		conf.NThreads = 100
	}

	// MaxLatency 兜底：scanIPWithSNI 以 latencyUs > latency*1000 比较（latency
	// 单位 ms）。MaxLatency > math.MaxInt64/1000 时 latency*1000 溢出为负数，
	// 所有 IP 都被判为"延迟超标"（静默空结果）；MaxLatency <= 0 同样全判
	// 超标。兜底：过大值钳制到最大不溢出值（保留"近乎不限"语义），无效值
	// 用 Check() 的默认值 200，并告警（conf 按值传入，修改不影响调用方）。
	const maxSafeLatencyMS = math.MaxInt64 / 1000
	if conf.MaxLatency <= 0 {
		l.WriteLog(fmt.Sprintf("⚠️ 最大延迟 %dms 无效，已使用默认值 200ms\n", conf.MaxLatency))
		conf.MaxLatency = 200
	} else if conf.MaxLatency > maxSafeLatencyMS {
		l.WriteLog(fmt.Sprintf("⚠️ 最大延迟 %dms 过大，已钳制为 %dms 以避免溢出\n", conf.MaxLatency, maxSafeLatencyMS))
		conf.MaxLatency = maxSafeLatencyMS
	}

	// 预解析 SNI 主机名（P2 优化）：避免每个 IP 重复 url.Parse。
	// 非法域名在此一次性失败并告警，而不是逐 IP 静默失败。
	sni, serr := extractHost(conf.SniDomain)
	if serr != nil {
		l.WriteLog(fmt.Sprintf("⚠️ 测试地址 %q 无效: %v，扫描终止\n", conf.SniDomain, serr))
		return nil, fmt.Errorf("测试地址 %q 无效: %w", conf.SniDomain, serr)
	}

	jobs := make(chan string, scanQueueBuffer)
	resultsChan := make(chan types.FinalResult, resultsBuffer)
	var wg sync.WaitGroup

	var bar *progressbar.ProgressBar

	// 扫描超时（秒），来自 conf.ScanTimeout，兜底 2s。
	scanTimeout := time.Duration(conf.ScanTimeout) * time.Second
	if scanTimeout <= 0 {
		scanTimeout = 2 * time.Second
	}

	// 定义一个适配器，把 logger 包装成 io.Writer
	loggerAdapter := logwriter.New(l)

	// 初始化进度条（节流渲染：Add 频率与扫描吞吐耦合，每次渲染都会经
	// logwriter.Writer → WriteLog → fmt.Print/EventsEmit，高并发下必须限流）
	bar = progressbar.NewOptions(total,
		progressbar.OptionSetWriter(loggerAdapter),
		progressbar.OptionSetDescription("    正在扫描 IP"),
		progressbar.OptionEnableColorCodes(l.GetColorCodes()),
		progressbar.OptionShowBytes(false), // 扫描不是字节，关闭它
		progressbar.OptionSetWidth(20),
		progressbar.OptionSetTheme(l.GetTheme()),
		progressbar.OptionThrottle(100*time.Millisecond),
	)

	defer bar.Close()
	// 启动工人（worker 数取自 conf.NThreads，与 flag 单一来源）
	for range conf.NThreads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done(): // 工人在处理每个 IP 前都会检查是否已停止
					return
				case ip, ok := <-jobs:
					if !ok {
						return
					}
					// 执行扫描（SNI 已预解析，延迟阈值取自 conf，与 flag 单一来源）
					res := scanIPWithSNI(ctx, ip, sni, scanTimeout, conf.MaxLatency)

					// 再次检查，防止在 scanIPWithSNI 完成期间 ctx 被取消
					if ctx.Err() != nil {
						return
					}

					// 只保留握手成功且延迟达标的结果进入深度测速
					if res.IsSuccess {
						resultsChan <- res
					}
					bar.Add(1)
				}
			}
		}()

	}

	// 投放任务
	go func() {
		defer close(jobs)
		for _, group := range ipGroups {
			for _, ip := range group {
				select {
				case <-ctx.Done(): // 如果任务取消，立即停止投放，释放协程
					return
				case jobs <- ip:
				}
			}
		}
	}()

	// 收集结果：后台 goroutine 独立填充 finalResults，
	// 通过 channel 返回结果，避免共享变量竞态
	resultsCh := make(chan []types.FinalResult, 1)
	go func() {
		var finalResults []types.FinalResult
		for r := range resultsChan {
			finalResults = append(finalResults, r)
		}
		resultsCh <- finalResults
	}()

	wg.Wait()

	// 中断路径（Esc/信号取消 ctx）：投放与 worker 提前退出，未处理的任务
	// 不会执行 bar.Add(1)，进度条停留在残缺状态，容易被误读为"卡住"而非
	// "已停止"。补齐剩余计数，让最终渲染显示满进度，与停止语义一致。
	if ctx.Err() != nil {
		if remaining := int64(total) - bar.State().CurrentNum; remaining > 0 {
			bar.Add(int(remaining))
		}
	}

	close(resultsChan)
	finalResults := <-resultsCh // 等待结果切片填充完毕

	// 按延迟排序：深度测速按此顺序投放，低延迟 IP 优先测速
	sort.Slice(finalResults, func(i, j int) bool {
		return finalResults[i].RawLatency < finalResults[j].RawLatency
	})

	return finalResults, nil
}

// deepTestWorkers 深度测速阶段的并发 worker 数
const deepTestWorkers = 10

// 启动测速（并发版）：worker 池并行测速，凑满 outCount 个合格 IP 即提前退出。
// conf 为启动阶段构建好的只读配置（按值传入），worker 并发运行期间不会被修改。
// 目标域名/最低速率直接取自 conf.SniDomain/conf.MinSpeed，不再重复传参；
// outCount 为调用方期望保留的结果数量（--out-num），保留为显式参数。
func RunDeepTest(ctx context.Context, conf ScanConfig, outCount int, finalResults []types.FinalResult, l ProgressLogger) []types.FinalResult {
	// 兜底：RunDeepTest 是导出 API，直接调用方可能未经 Check() 钳制。
	// outCount <= 0 时 limit/workers 均为 0，函数静默返回 nil，调用方无法
	// 区分"无合格 IP"与"参数无效"。兜底为 1 并告警（与 RunScanPool 对
	// NThreads <= 0 的兜底风格一致）。
	if outCount <= 0 {
		l.WriteLog(fmt.Sprintf("⚠️ 结果数量 %d 无效，已使用默认值 1\n", outCount))
		outCount = 1
	}

	// WsConnect 兜底：RunDeepTest 是导出 API，直接调用方可能未经 Check() 清洗。
	// 非法 WS 路径会使 checkWSAvailabilityWithHost 对每个 IP 返回配置错误；
	// 若被映射为"WS 被封锁"，全部候选会被写入黑名单（全量误拉黑）。
	// conf 按值传入，此处清空仅禁用本次运行的 WS 检测并告警。
	if conf.WsConnect != "" && !IsValidWSPath(conf.WsConnect) {
		l.WriteLog(fmt.Sprintf("⚠️ WS 路径 %q 非法，本次运行已禁用 WS 检测\n", conf.WsConnect))
		conf.WsConnect = ""
	}

	// MinSpeed 兜底：NaN 对任何数值比较均为 false，测速筛选 speed < NaN 恒为
	// false，任何测速成功的 IP 都会通过阈值（过滤静默失效，结果混入慢节点）。
	// CLI 入口经 Check() 保证；直接调用方兜底为 Check() 的默认值 5 并告警。
	if math.IsNaN(conf.MinSpeed) {
		l.WriteLog(fmt.Sprintf("⚠️ 最低下载速度 %v 无效（NaN），已使用默认值 5\n", conf.MinSpeed))
		conf.MinSpeed = 5
	}

	if len(finalResults) == 0 {
		return nil
	}

	// 预解析测速目标（P2 优化）：避免每个 IP 重复 url.Parse。
	// 非法域名在此一次性失败并告警，而不是逐 IP 报"无效的域名"。
	u, hostDomain, perr := parseHostURL(conf.SniDomain)
	if perr != nil {
		l.WriteLog(fmt.Sprintf("⚠️ 测试地址 %q 无效: %v，测速终止\n", conf.SniDomain, perr))
		return nil
	}

	var finalSorted []types.FinalResult
	var invalidIPs []types.IPAddr
	var mu sync.Mutex

	// 扫描阶段保留的全部达标 IP（IsSuccess=true）都进入深度测速
	// （已按延迟排序、按序投放，低延迟 IP 优先测速）；凑满 outCount 个
	// 合格 IP 即提前退出，合格 IP 不足时才会测完全部候选
	limit := len(finalResults)

	// 内部 context：凑满 outCount 个合格 IP 或用户手动停止时，立即取消所有测速
	testCtx, cancelTest := context.WithCancel(ctx)
	defer cancelTest()

	// 测速超时（秒），来自 conf.SpeedTimeout，兜底 5s
	speedTimeout := time.Duration(conf.SpeedTimeout) * time.Second
	if speedTimeout <= 0 {
		speedTimeout = 5 * time.Second
	}

	// 共享测速 Transport（P1 优化）：整批测速复用一个传输层，连接池按
	// URL 主机（各测速 IP:443）分键，不会跨 IP 串用连接。
	// 拨号超时随测速总时长缩放（取一半，最低 1s），见 speedDialTimeout。
	transport := newSpeedTransport(hostDomain, speedDialTimeout(speedTimeout))
	defer transport.CloseIdleConnections()

	// 共享进度条：显示已测完的 IP 数量（节流渲染，避免高并发下刷屏/闪烁）
	loggerAdapter := logwriter.New(l)
	bar := progressbar.NewOptions(limit,
		progressbar.OptionSetWriter(loggerAdapter),
		progressbar.OptionSetDescription("    正在下载测速"),
		progressbar.OptionEnableColorCodes(l.GetColorCodes()),
		progressbar.OptionShowBytes(false),
		progressbar.OptionSetWidth(20),
		progressbar.OptionSetTheme(l.GetTheme()),
		progressbar.OptionThrottle(100*time.Millisecond),
	)
	defer bar.Close()

	jobs := make(chan types.FinalResult)
	var wg sync.WaitGroup
	var passed int32 // 已凑齐的合格 IP 数

	// 启动并发 worker（不超过候选数量）
	workers := min(deepTestWorkers, limit)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for res := range jobs {
				// 已取消（用户停止或凑齐结果）则立即退出
				if testCtx.Err() != nil {
					return
				}
				bestIP := res.IP

				// WS 检查与测速并发执行：避免两者耗时相加。
				// WS 失败时 helper 会取消测速并返回 wsBlocked。
				// u/hostDomain/transport 为整批预解析与共享资源（P1/P2 优化）。
				speed, elapsed, err, wsBlocked := conf.runSpeedWithWSCheck(testCtx, bestIP, u, hostDomain, speedTimeout, transport, l)
				bar.Add(1)

				if wsBlocked {
					l.WriteLog(fmt.Sprintf("跳过测速：⚠️ [%s] WS 连接被封锁\n", bestIP))
					mu.Lock()
					invalidIPs = append(invalidIPs, types.IPAddr{Address: bestIP}) // 记录失败者
					mu.Unlock()
					continue
				}

				if err != nil {
					if testCtx.Err() != nil {
						return // 被取消导致的错误，不算异常
					}
					// 看门狗因 2s 未收到首字节而取消：已打印"首字节超时，跳过"，此处静默跳过，避免重复/矛盾日志
					if errors.Is(err, ErrFirstByteTimeout) {
						continue
					}
					l.WriteLog(fmt.Sprintf("    下载测速异常: %v [%s]\n", err, bestIP))
					continue
				} else if speed < conf.MinSpeed {
					l.WriteLog(fmt.Sprintf("    速率过低: [%s] 速度: %.2f MB/s\n", bestIP, speed))
					continue
				} else {
					// 耗时并入成功日志单行输出（不再逐 IP 单独打印"下载耗费时间"，
					// 避免 10 worker 并发时日志交错刷屏）
					l.WriteLog(fmt.Sprintf("测速通过： [%s]（%.2f MB/s 耗时 %.2fs）\n", bestIP, speed, elapsed.Seconds()))
				}

				mu.Lock()
				finalSorted = append(finalSorted, types.FinalResult{
					IP:          bestIP,
					DownloadMBs: speed,       // 对应结构体中的 DownloadMBs 字段
					Latency:     res.Latency, // 把第一轮测得的延迟也带过来，方便存入 CSV
					CreatedAt:   time.Now(),  // 记录这一刻的时间
				})
				mu.Unlock()

				// 凑满 outCount 个合格 IP，取消剩余测速，提前退出
				if atomic.AddInt32(&passed, 1) >= int32(outCount) {
					cancelTest()
					return
				}
			}
		}()
	}

	// 投放任务
	go func() {
		defer close(jobs)
		for i := 0; i < limit; i++ {
			select {
			case <-ctx.Done(): // 用户手动停止
				cancelTest()
				return
			case <-testCtx.Done(): // 已凑齐结果，停止投放
				return
			case jobs <- finalResults[i]:
			}
		}
	}()

	wg.Wait()

	// 用户中断路径：未处理的任务不会执行 bar.Add(1)，补齐剩余计数，
	// 避免残缺进度条被误读为"卡住"。凑满 outCount 的正常提前退出
	// （testCtx 取消、ctx 未取消）不补齐进度条——剩余候选并未测速，
	// 但打印一行提示，避免"进度条没走完就出结果"被误读为卡住。
	if ctx.Err() != nil {
		if remaining := int64(limit) - bar.State().CurrentNum; remaining > 0 {
			bar.Add(int(remaining))
		}
	} else if testCtx.Err() != nil && atomic.LoadInt32(&passed) >= int32(outCount) {
		l.WriteLog(fmt.Sprintf("已凑满 %d 个优质 IP，跳过剩余候选\n", outCount))
	}

	// 汇总失效结果：中断路径同样保存已确认项（见 finalizeDeepTest）
	finalizeDeepTest(ctx, conf, invalidIPs, l)

	// 按速度再次排序
	sort.Slice(finalSorted, func(i, j int) bool {
		return finalSorted[i].DownloadMBs > finalSorted[j].DownloadMBs
	})

	// 并发下可能多收集到几个合格结果，只保留速度最优的前 outCount 个
	if len(finalSorted) > outCount {
		finalSorted = finalSorted[:outCount]
	}

	return finalSorted
}

// finalizeDeepTest 汇总深度测速的失效结果：invalidIPs 只含已确认 WS 被封锁
// 的 IP（未测速项不在其中），因此中断路径（ctx 取消，Ctrl+C/Esc）下照常
// 写入黑名单同样安全——与 CheckWSConnections/finalizeWSResults 的中断汇总
// 语义一致，避免本轮已确认的失效 IP 丢失、下次扫描重复探测。
// blacklistPath 为空（黑名单关闭的默认语义）时跳过写入并提示。
func finalizeDeepTest(ctx context.Context, conf ScanConfig, invalidIPs []types.IPAddr, l types.Logger) {
	if conf.BlacklistPath != "" {
		SaveNotWork(conf.BlacklistPath, invalidIPs, l)
	} else if len(invalidIPs) > 0 {
		l.WriteLog(fmt.Sprintf("黑名单未启用（未指定 --blacklist-path），%d 个不可用 IP 未写入黑名单\n", len(invalidIPs)))
	}
	if ctx.Err() != nil {
		l.WriteLog("🛑 深度测速已手动停止")
	}
}
