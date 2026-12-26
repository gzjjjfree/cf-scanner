package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/schollz/progressbar/v3"
)

type writerWrapper struct {
	l Logger
}

func (w writerWrapper) Write(p []byte) (n int, err error) {
	// 将进度条发送过来的 []byte 转换为 string，并调用你的接口方法
	msg := string(p)

	w.l.WriteLog(msg)

	return len(p), nil
}

// RunScanPool 启动并发扫描
func RunScanPool(ctx context.Context, ipGroups [][]string, workerCount int, domain string, latency int64, total int, l Logger) []FinalResult {
	jobs := make(chan string, 200)
	resultsChan := make(chan FinalResult, 200)
	var wg sync.WaitGroup

	var bar *progressbar.ProgressBar

	// 扫描超时（秒），可通过 Conf.ScanTimeout 配置，兜底 2s
	scanTimeout := time.Duration(Conf.ScanTimeout) * time.Second
	if scanTimeout <= 0 {
		scanTimeout = 2 * time.Second
	}

	// 定义一个适配器，把 logger 包装成 io.Writer
	loggerAdapter := writerWrapper{l: l}

	// 初始化进度条（节流渲染：Add 频率与扫描吞吐耦合，每次渲染都会经
	// writerWrapper → WriteLog → fmt.Print/EventsEmit，高并发下必须限流）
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
	// 启动工人
	for range workerCount {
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
					// 执行扫描
					res := ScanIP(ctx, ip, domain, scanTimeout, latency)

					// 再次检查，防止在 ScanIP 完成期间 ctx 被取消
					if ctx.Err() != nil {
						return
					}

					if res.isSuccess {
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
	resultsCh := make(chan []FinalResult, 1)
	go func() {
		var finalResults []FinalResult
		for r := range resultsChan {
			finalResults = append(finalResults, r)
		}
		resultsCh <- finalResults
	}()

	wg.Wait()
	// 停止旋转图标
	//fmt.Print("\r") // 结束后清除掉那个图标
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

// 启动测速（并发版）：worker 池并行测速，凑满 outCount 个合格 IP 即提前退出
func RunDeepTest(ctx context.Context, outCount int, domain string, minSpeed float64, finalResults []FinalResult, l Logger) []FinalResult {
	if len(finalResults) == 0 {
		return nil
	}

	var finalSorted []FinalResult
	var invalidIPs []IPAddr
	var mu sync.Mutex

	// 只测延迟最优的前 outCount*factor 个 IP，避免串行测完所有通过第一阶段的 IP
	limit := min(len(finalResults), outCount*deepTestLimitFactor)

	// 内部 context：凑满 outCount 个合格 IP 或用户手动停止时，立即取消所有测速
	testCtx, cancelTest := context.WithCancel(ctx)
	defer cancelTest()

	// 测速超时（秒），可通过 Conf.SpeedTimeout 配置，兜底 5s
	speedTimeout := time.Duration(Conf.SpeedTimeout) * time.Second
	if speedTimeout <= 0 {
		speedTimeout = 5 * time.Second
	}

	// 共享进度条：显示已测完的 IP 数量（节流渲染，避免高并发下刷屏/闪烁）
	loggerAdapter := writerWrapper{l: l}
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

	jobs := make(chan FinalResult)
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

				if Conf.Wsconnet != "" {
					if !Conf.checkWSAvailability(bestIP, domain) {
						l.WriteLog(fmt.Sprintf("⚠️ [%s] WS 连接被封锁，跳过测速\n", bestIP))
						mu.Lock()
						invalidIPs = append(invalidIPs, IPAddr{Address: bestIP}) // 记录失败者
						mu.Unlock()
						bar.Add(1)
						continue
					}
				}

				speed, err := TestSpeed(testCtx, bestIP, domain, speedTimeout, l)
				bar.Add(1)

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
				} else if speed < minSpeed {
					l.WriteLog(fmt.Sprintf("速率过低: [%s] 速度: %.2f MB/s\n", bestIP, speed))
					continue
				} else {
					l.WriteLog(fmt.Sprintf("🚀 [%s] 速度: %.2f MB/s\n", bestIP, speed))
				}

				mu.Lock()
				finalSorted = append(finalSorted, FinalResult{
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

	if ctx.Err() != nil {
		l.WriteLog("🛑 深度测速已手动停止")
	} else {
		Conf.SaveNotWork(invalidIPs)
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

// 模拟检测逻辑
func (c *ScanConfig) checkWSAvailability(ip string, host string) bool {
	// 防御性校验：Wsconnet 会被直接拼接进 wss:// URL，
	// 必须确保其为安全纯路径，防止注入 query/fragment/userinfo 改变请求语义或劫持目标主机
	if c.Wsconnet != "" && !IsValidWSPath(c.Wsconnet) {
		fmt.Printf("WS 路径非法，拒绝发起连接: %q\n", c.Wsconnet)
		return false
	}

	// 提取不含端口的主机名用于 TLS SNI；连接固定 443，WS URL 也用该主机名
	hostName, err := extractHost(host)
	if err != nil {
		fmt.Printf("解析 Host 失败: %v\n", err)
		return false
	}

	// 统一校验策略：直连测速 IP 但 SNI 设为目标域名，证书校验正常进行，
	// 与 ScanIP/TestSpeed 保持一致（均不跳过证书校验，避免 MITM）。
	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{ServerName: hostName},
		NetDial: func(network, addr string) (net.Conn, error) {
			return net.DialTimeout(network, ip+":443", 3*time.Second)
		},
	}

	// 尝试建立连接：接收 conn 和 resp
	conn, resp, err := dialer.Dial("wss://"+hostName+c.Wsconnet, nil)
	if err != nil {
		// 1. 当 err != nil 且有 HTTP 响应（如 403/502 等）时，必须关闭 Body 释放连接资源
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		if conn != nil {
			conn.Close()
		}
		return false
	}

	// 2. 当连接成功（err == nil）时，因为这只是检测，必须立即关闭 conn，防止连接泄漏！
	conn.Close()
	return true
}
