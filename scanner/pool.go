package scanner

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gzjjjfree/cf-scanner/internal/logwriter"
	"github.com/gzjjjfree/cf-scanner/internal/types"
	"github.com/schollz/progressbar/v3"
)

// scanQueueBuffer / resultsBuffer 是扫描阶段任务与结果 channel 的缓冲区大小：
// 缓冲让投放协程与 worker 解耦（worker 忙时投放可暂存任务），200 在内存
// 占用（每条仅一个 IP 字符串/一个小结构体）与吞吐之间取得平衡。
const (
	scanQueueBuffer = 200
	resultsBuffer   = 200
)

// RunScanPool 启动并发扫描。conf 为启动阶段构建好的只读配置（按值传入），
// 运行期不再修改，无需锁保护。worker 数/目标域名/延迟阈值直接取自
// conf.NThreads/conf.SniDomain/conf.MaxLatency，不再重复传参（避免两个真相来源漂移）；
// total 为待扫描 IP 总数，由调用方统计（仅用于进度条）。
func RunScanPool(ctx context.Context, conf ScanConfig, ipGroups [][]string, total int, l types.Logger) []types.FinalResult {
	// 预解析 SNI 主机名（P2 优化）：避免每个 IP 重复 url.Parse。
	// 非法域名在此一次性失败并告警，而不是逐 IP 静默失败。
	sni, serr := extractHost(conf.SniDomain)
	if serr != nil {
		l.WriteLog(fmt.Sprintf("⚠️ 测试地址 %q 无效: %v，扫描终止\n", conf.SniDomain, serr))
		return nil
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

					// 再次检查，防止在 ScanIP 完成期间 ctx 被取消
					if ctx.Err() != nil {
						return
					}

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

	// 按延迟排序
	sort.Slice(finalResults, func(i, j int) bool {
		return finalResults[i].RawLatency < finalResults[j].RawLatency
	})

	return finalResults
}

// deepTestWorkers 深度测速阶段的并发 worker 数
const deepTestWorkers = 10

// deepTestLimitFactor 深度测速的候选数量倍数：
// 第一阶段（延迟过滤）可能通过几百上千个 IP，全部串行测速耗时为 N × 超时；
// 只测延迟最优的前 outCount*factor 个，就足够优选出 outCount 个高质量 IP。
const deepTestLimitFactor = 3

// 启动测速（并发版）：worker 池并行测速，凑满 outCount 个合格 IP 即提前退出。
// conf 为启动阶段构建好的只读配置（按值传入），worker 并发运行期间不会被修改。
// 目标域名/最低速率直接取自 conf.SniDomain/conf.MinSpeed，不再重复传参；
// outCount 为调用方期望保留的结果数量（--out-num），保留为显式参数。
func RunDeepTest(ctx context.Context, conf ScanConfig, outCount int, finalResults []types.FinalResult, l types.Logger) []types.FinalResult {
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

	// 只测延迟最优的前 outCount*factor 个 IP，避免串行测完所有通过第一阶段的 IP
	limit := min(len(finalResults), outCount*deepTestLimitFactor)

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
		progressbar.OptionSetDescription("    正在深度测速"),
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
				speed, err, wsBlocked := conf.runSpeedWithWSCheck(testCtx, bestIP, u, hostDomain, speedTimeout, transport, l)
				bar.Add(1)

				if wsBlocked {
					l.WriteLog(fmt.Sprintf("⚠️ [%s] WS 连接被封锁，跳过测速\n", bestIP))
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
					l.WriteLog(fmt.Sprintf("下载测速异常: %v [%s]\n", err, bestIP))
					continue
				} else if speed < conf.MinSpeed {
					l.WriteLog(fmt.Sprintf("速率过低: [%s] 速度: %.2f MB/s\n", bestIP, speed))
					continue
				} else {
					l.WriteLog(fmt.Sprintf("🚀 [%s] 速度: %.2f MB/s\n", bestIP, speed))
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
	// （testCtx 取消、ctx 未取消）不补齐——剩余候选并未测速，结果另行输出。
	if ctx.Err() != nil {
		if remaining := int64(limit) - bar.State().CurrentNum; remaining > 0 {
			bar.Add(int(remaining))
		}
	}

	if ctx.Err() != nil {
		l.WriteLog("🛑 深度测速已手动停止")
	} else if conf.BlacklistPath != "" {
		SaveNotWork(conf.BlacklistPath, invalidIPs, l)
	} else if len(invalidIPs) > 0 {
		l.WriteLog(fmt.Sprintf("黑名单未启用（未指定 --blacklist-path），%d 个不可用 IP 未写入黑名单\n", len(invalidIPs)))
	}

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
