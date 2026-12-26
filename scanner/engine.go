package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gzjjjfree/cf-scanner/internal/types"
)

// ScanIP 对指定 IP 进行探测。
// 导出入口：每次调用解析一次 domain。批量场景（RunScanPool）应预解析
// SNI 后调用 scanIPWithSNI，避免每个 IP 重复 url.Parse（P2 优化）。
func ScanIP(ctx context.Context, ip string, domain string, timeout time.Duration, latency int64) types.FinalResult {
	// 提取纯域名用于 SNI（不含端口；非法域名判为失败，避免 panic）
	sni, err := extractHost(domain)
	if err != nil {
		return types.FinalResult{IP: ip, IsSuccess: false}
	}
	return scanIPWithSNI(ctx, ip, sni, timeout, latency)
}

// scanIPWithSNI 是 ScanIP 的内部实现：sni 为已预解析的纯域名（不含端口）。
// 批量扫描时由调用方预解析一次，避免每 IP 重复 url.Parse。
func scanIPWithSNI(ctx context.Context, ip string, sni string, timeout time.Duration, latency int64) types.FinalResult {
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
		// 如果失败，返回 IP，但标记 IsSuccess 为 false
		return types.FinalResult{IP: ip, IsSuccess: false}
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

	// HandshakeContext 随 ctx 取消立即返回（Esc/Ctrl+C 后不再占住 worker
	// 直到 deadline），超时仍由派生 ctx 兜底（与旧 SetDeadline(timeout) 等价）。
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, timeout)
	defer cancelHandshake()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		return types.FinalResult{IP: ip, IsSuccess: false}
	}

	// 计算延迟。RawLatency 存微秒：毫秒截断会把亚毫秒差异抹成同值，
	// 丢失排序粒度；显示仍用 ms（保留一位小数）。
	duration := time.Since(start)
	latencyUs := duration.Microseconds()

	// 延迟超过 latency 不返回（latency 单位为 ms，换算成 µs 比较）
	if latencyUs > latency*1000 {
		return types.FinalResult{IP: ip, IsSuccess: false}
	}

	return types.FinalResult{
		IP:         ip,
		Latency:    fmt.Sprintf("%.1fms", float64(latencyUs)/1000),
		RawLatency: latencyUs, // 存入纯数字（微秒）
		IsSuccess:  true,
	}
}

// SpeedResult 存储测速结果
type SpeedResult struct {
	IP    string
	Speed float64 // 单位: MB/s
}

// ErrFirstByteTimeout 看门狗因 firstByteTimeout 内未收到首字节而取消测速时返回的哨兵错误。
// RunDeepTest 识别后应静默跳过，避免与看门狗已打印的“首字节超时，跳过”重复/矛盾。
var ErrFirstByteTimeout = errors.New("首字节超时，跳过")

// deepTestSampleBytes 深度测速的采样字节阈值：
// 下载满这么多字节即可计算速度并提前结束，不必等满整个超时窗口。
const deepTestSampleBytes = 10 * 1024 * 1024 // 10MB

// firstByteTimeout 测速看门狗等待首字节的最长时间：
// 超时未收到首字节则取消本次测速。
const firstByteTimeout = 2 * time.Second

// speedClientTimeoutBuffer 是 http.Client 整体超时相对测速采样超时的缓冲量：
// 采样 ctx 在 timeout 处截止，Client 超时略晚于它，确保正常路径由采样 ctx
// 先触发（错误语义更精确），Client 超时只兜底异常挂起。
const speedClientTimeoutBuffer = 5 * time.Second

// readBufferSize 是测速读取的缓冲区大小（64KB）：
// 足够大以减少 Read 系统调用次数，又不至于浪费内存。
const readBufferSize = 64 * 1024

// speedDialTimeout 计算测速的 TCP 拨号超时：随测速总时长缩放（取一半），
// 并限制最低 1s。固定 5s 会与 SpeedTimeout 配置冲突：配置较小时拨号会
// 拖慢整体超时，配置较大时又过早放弃连接。
func speedDialTimeout(timeout time.Duration) time.Duration {
	dialTimeout := timeout / 2
	if dialTimeout < time.Second {
		dialTimeout = time.Second
	}
	return dialTimeout
}

// newSpeedTransport 创建测速用的 http.Transport：
// TLS SNI 设为目标域名（证书按 SNI 匹配，不跳过校验，避免 MITM），
// 拨号目标由请求 URL 的主机决定（调用方把 URL 主机设为测速 IP:443）。
//
// 同一批测速（RunDeepTest）可共享一个 Transport：连接池按 URL 主机
// （即各测速 IP）分键，不会跨 IP 复用连接；相比每 IP 新建 Transport，
// 省去重复的传输层构造开销（P1 优化）。transport 的生命周期由调用方
// 管理（用完 CloseIdleConnections）。
func newSpeedTransport(hostDomain string, dialTimeout time.Duration) *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{
			// 统一校验策略：与 checkWSAvailability 一致，不跳过证书校验。
			// 直连测速 IP 但 ServerName(SNI) 设为目标域名，证书按 SNI 匹配，
			// 校验可正常通过；同时避免测速连接被 MITM。
			ServerName: hostDomain,
		},
		// 核心逻辑：拨号目标即请求 URL 的主机（测速 IP:443，由 testSpeed 设置）
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialer := &net.Dialer{Timeout: dialTimeout}
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2: false, // 不强制启用 HTTP/2，测速保持 HTTP/1.1 行为
		// 禁用自动解压：若服务器返回 gzip 等压缩内容，resp.Body.Read 读到的是
		// 解压后的字节，速度会基于解压流量而非线路流量计算，导致高估真实带宽
		DisableCompression: true,
	}
}

// TestSpeed 对指定 IP 进行下载测速。
// 导出入口：每次调用解析一次 domain 并自建 Transport。批量场景
// （RunDeepTest）应预解析后调用 testSpeed 并共享 Transport
// （P1/P2 优化）。
func TestSpeed(parentCtx context.Context, ip string, domain string, timeout time.Duration, l types.Logger) (float64, error) {
	// 修正 domain 参数，统一为 https URL（去掉端口）与纯主机名
	u, hostDomain, err := parseHostURL(domain)
	if err != nil {
		return 0, fmt.Errorf("无效的域名 %q: %w", domain, err)
	}

	// 拨号超时随测速总时长缩放（取一半），不能固定 5s：
	// 配置较小时拨号会拖慢整体超时，配置较大时又过早放弃连接。
	// 这里只约束 TCP 拨号，TLS 握手与首字节仍由请求 ctx 兜底。
	transport := newSpeedTransport(hostDomain, speedDialTimeout(timeout))
	// 测速返回前关闭空闲连接，防止文件描述符泄漏
	defer transport.CloseIdleConnections()

	return testSpeed(parentCtx, ip, u, hostDomain, timeout, l, transport)
}

// testSpeed 是 TestSpeed 的内部实现：u/hostDomain 已由调用方预解析，
// transport 可跨多次调用共享（连接池按 URL 主机分键，见 newSpeedTransport）。
func testSpeed(parentCtx context.Context, ip string, u *url.URL, hostDomain string, timeout time.Duration, l types.Logger, transport *http.Transport) (float64, error) {
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout + speedClientTimeoutBuffer, // 测速超时稍长一点
	}

	// 构造下载请求：URL 主机设为测速 IP:443（而非域名），使连接池按 IP
	// 分键——共享 Transport 时不会把 A IP 的连接复用给 B IP 的请求。
	// Host 头仍显式设为域名（与 SNI/证书一致）。
	// 建议在服务器上放一个 100MB 的测试文件，如果没有，可以暂时请求主页
	reqURL := *u
	reqURL.Host = net.JoinHostPort(ip, "443")
	req, err := http.NewRequest("GET", reqURL.String(), nil)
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

	// 检查 HTTP 状态码：非 2xx（如 403/404/502 错误页）的响应体不能计入测速，
	// 否则较大的错误页会把不可用 IP 的测速结果虚增到阈值之上
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("测速请求返回非 2xx 状态码: %d %s", resp.StatusCode, resp.Status)
	}

	// 设置一个标记，用于判断是否已经成功接收到首字节
	firstByteReceived := make(chan struct{})
	firstByteClosed := false

	// 看门狗是否已因首字节超时（firstByteTimeout）而取消测速
	var watchdogFired atomic.Bool

	// 启动定时器监控首字节
	go func() {
		timer := time.NewTimer(firstByteTimeout)
		defer timer.Stop()
		select {
		case <-firstByteReceived:
			// 正常接收到首字节，协程安全退出
			return
		case <-ctx.Done(): // 关键：如果用户按了停止，立即退出监控
			return
		case <-timer.C:
			// 二次确认：首字节可能恰在超时边界到达，select 随机性可能误判，
			// 触发前非阻塞复查 firstByteReceived 是否已关闭，已关闭则安全退出
			select {
			case <-firstByteReceived:
				return
			default:
			}
			// 超时未收到首字节：取消上下文，让主循环通过 ctx.Done() 分支退出，
			// 避免直接 Close Body 与主循环的 Read 竞态（导致“use of closed network connection”）
			l.WriteLog(fmt.Sprintf("\n[IP: %s] 首字节超时，跳过\n", ip))
			watchdogFired.Store(true)
			cancelScan()
		}
	}()

	// 核心：在规定时间内读取数据
	// 我们手动处理读取过程，计算读取了多少字节
	var downloadedBytes int64
	buffer := make([]byte, readBufferSize)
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
		// Read 允许返回 (0, nil)（io.Reader 契约），此时尚未收到任何字节，
		// 不能清除 firstByte，否则后续字节不再设置 downloadStart，导致误报"测速数据不足"
		if firstByte && (n > 0 || readErr != nil) {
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
