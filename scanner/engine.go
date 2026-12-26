package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// ScanIP 对指定 IP 进行探测
func ScanIP(ctx context.Context, ip string, domain string, timeout time.Duration, latency int64) FinalResult {
	// 提取纯域名用于 SNI（不含端口；非法域名判为失败，避免 panic）
	sni, err := extractHost(domain)
	if err != nil {
		return FinalResult{IP: ip, isSuccess: false}
	}

	network := "tcp"
	if strings.Contains(ip, ":") {
		network = "tcp6"
	}

	start := time.Now()

	// 使用 Dialer 配合 Context
	dialer := net.Dialer{
		Timeout: timeout,
	}

	// 拨号测试
	conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, "443"))
	if err != nil {
		// 如果失败，返回 IP，但标记 isSuccess 为 false
		return FinalResult{IP: ip, isSuccess: false}
	}
	defer conn.Close()

	// TLS 握手测试
	// 统一校验策略：与 checkWSAvailability 一致，不跳过证书校验。
	// 虽然是直连 IP，但 ServerName(SNI) 设为目标域名，CF 边缘节点按 SNI
	// 返回该域名的证书，证书主机名与 SNI 匹配，校验可正常通过；
	// 若某 IP 返回无效/不匹配证书，说明该 IP 不可用，判为失败是正确行为。
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: sni,
	})

	// TLS 握手没有直接传 ctx 的方法, 在握手前检查一次 ctx
	select {
	case <-ctx.Done():
		return FinalResult{IP: ip, isSuccess: false}
	default:
	}

	tlsConn.SetDeadline(time.Now().Add(timeout))
	err = tlsConn.Handshake()
	if err != nil {
		return FinalResult{IP: ip, isSuccess: false}
	}

	// 计算延迟
	duration := time.Since(start)

	// 延迟超过 latency 不返回
	if duration.Milliseconds() > latency {
		return FinalResult{IP: ip, isSuccess: false}
	}

	return FinalResult{
		IP:         ip,
		Latency:    fmt.Sprintf("%dms", duration.Milliseconds()),
		RawLatency: duration.Milliseconds(), // 存入纯数字
		isSuccess:  true,
	}
}

// SpeedResult 存储测速结果
type SpeedResult struct {
	IP    string
	Speed float64 // 单位: MB/s
}

// ErrFirstByteTimeout 看门狗因 2s 内未收到首字节而取消测速时返回的哨兵错误。
// RunDeepTest 识别后应静默跳过，避免与看门狗已打印的“首字节超时，跳过”重复/矛盾。
var ErrFirstByteTimeout = errors.New("首字节超时，跳过")

// deepTestSampleBytes 深度测速的采样字节阈值：
// 下载满这么多字节即可计算速度并提前结束，不必等满整个超时窗口。
const deepTestSampleBytes = 10 * 1024 * 1024 // 10MB

// TestSpeed 对指定 IP 进行下载测速
func TestSpeed(parentCtx context.Context, ip string, domain string, timeout time.Duration, l Logger) (float64, error) {
	// 修正 domain 参数，统一为 https URL（去掉端口）与纯主机名
	u, hostDomain, err := parseHostURL(domain)
	if err != nil {
		return 0, fmt.Errorf("无效的域名 %q: %w", domain, err)
	}

	// 创建一个自定义的传输层
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			// 统一校验策略：与 checkWSAvailability 一致，不跳过证书校验。
			// 直连测速 IP 但 ServerName(SNI) 设为目标域名，证书按 SNI 匹配，
			// 校验可正常通过；同时避免测速连接被 MITM。
			ServerName: hostDomain,
		},
		// 核心逻辑：强制将所有连接指向指定的测速 IP
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: 5 * time.Second}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, "443"))
		},
		ForceAttemptHTTP2: false, // 不强制启用 HTTP/2，测速保持 HTTP/1.1 行为
	}

	// 测速返回前关闭空闲连接，防止文件描述符泄漏
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout + 5*time.Second, // 测速超时稍长一点
	}

	// 构造下载请求
	// 建议在服务器上放一个 100MB 的测试文件，如果没有，可以暂时请求主页
	url := u.String()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return 0, fmt.Errorf("构造请求失败: %w", err)
	}
	// 必须手动指定 Host，这要和你的域名完全一致
	req.Host = hostDomain
	// 补齐模拟浏览器的头部
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	// 使用 Context 实现“采样时间一到立即切断”, 记得把 parentCtx 传进去
	ctx, cancelScan := context.WithTimeout(parentCtx, timeout)
	defer cancelScan()
	req = req.WithContext(ctx)

	resp, err := client.Do(req)
	if err != nil {
		// 情况 A：连接阶段就超时了，或者网络根本不通
		// 此时 resp 是 nil，直接返回 0，不需要 Close
		return 0, err
	}

	defer resp.Body.Close()

	// 设置一个标记，用于判断是否已经成功接收到首字节
	firstByteReceived := make(chan struct{})
	firstByteClosed := false

	// 看门狗是否已因 2s 未收到首字节而取消测速
	var watchdogFired atomic.Bool

	// 启动定时器监控首字节
	go func() {
		select {
		case <-firstByteReceived:
			// 正常接收到首字节，协程安全退出
			return
		case <-ctx.Done(): // 关键：如果用户按了停止，立即退出监控
			return
		case <-time.After(2 * time.Second):
			// 2秒内未收到首字节：取消上下文，让主循环通过 ctx.Done() 分支退出，
			// 避免直接 Close Body 与主循环的 Read 竞态（导致“use of closed network connection”）
			l.WriteLog(fmt.Sprintf("\n[IP: %s] 首字节超时，跳过\n", ip))
			watchdogFired.Store(true)
			cancelScan()
		}
	}()

	// 核心：在规定时间内读取数据
	// 我们手动处理读取过程，计算读取了多少字节
	var downloadedBytes int64
	buffer := make([]byte, 64*1024) // 64KB 缓冲区
	// 记录真正开始下载的时间（排除握手时间）
	var downloadStart time.Time
	firstByte := true
	downloadStarted := false

	// 读取内容并计算字节数
	for {
		// 如果外部取消了，通过 ctx.Done() 分支退出，避免直接 Close Body 引发竞态
		select {
		case <-ctx.Done():
			resp.Body.Close() // 强制关闭连接
			if watchdogFired.Load() {
				return 0, ErrFirstByteTimeout
			}
			return 0, ctx.Err()
		default:
		}
		n, readErr := resp.Body.Read(buffer)
		if firstByte {
			if !firstByteClosed {
				close(firstByteReceived) // 核心：通知上面的协程，我们拿到数据了！
				firstByteClosed = true
			}
			if n > 0 && !downloadStarted {
				downloadStart = time.Now() // 记录收到第一个字节的时间
				downloadStarted = true
			}
			firstByte = false
		}

		if n > 0 {
			downloadedBytes += int64(n)
			// 下载满采样字节即提前结束：速度已经算得出来，不必等满整个超时窗口
			if downloadedBytes >= deepTestSampleBytes {
				break
			}
		}

		if readErr != nil {
			// 看门狗已杀掉该连接：返回哨兵错误，由 RunDeepTest 静默跳过
			if watchdogFired.Load() {
				return 0, ErrFirstByteTimeout
			}
			// 情况 B：读取过程中时间到了（context deadline exceeded）或正常 EOF
			// 这是正常的，我们跳出循环去计算已经下载了多少
			if errors.Is(readErr, context.DeadlineExceeded) || errors.Is(readErr, io.EOF) {
				break
			}
			// 如果是其他真实的读取错误，才返回 error
			return 0, readErr
		}
	}

	// 使用真正下载所耗费的时间来计算，这样结果最准
	if !downloadStarted {
		// 没有收到任何字节，无法计算速度
		return 0, fmt.Errorf("测速数据不足")
	}
	actualDuration := time.Since(downloadStart).Seconds()
	l.WriteLog(fmt.Sprintf("下载耗费时间: %.2f 秒 ", actualDuration))
	if actualDuration <= 0 || downloadedBytes == 0 {
		return 0, fmt.Errorf("测速数据不足")
	}

	// 公式：字节 / 1024 / 1024 / 秒
	MBs := (float64(downloadedBytes)) / (1024 * 1024) / actualDuration
	return MBs, nil
}
