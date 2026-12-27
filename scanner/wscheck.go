package scanner

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/gzjjjfree/cf-scanner/v2/internal/notwork"
	"github.com/gzjjjfree/cf-scanner/v2/internal/types"
)

// 本文件集中 WS 检测相关的业务流程：
//   - CheckWSConnections：对已有结果文件中的地址批量检测 WS 可用性；
//   - SaveNotWork：把检测失败的地址写入黑名单文件；
//   - checkWSAvailability / runSpeedWithWSCheck：测速阶段的单 IP WS 检查。
// 配置定义与参数校验（ScanConfig/Check）保留在 models.go。

// wsCheckWorkers CheckWSConnections 批量 WS 检测的并发 worker 数上限，
// 避免串行检测数百 IP 时整体耗时达 N × 超时。
const wsCheckWorkers = 20

// CheckWSConnections 的检测结果三态（results 切片元素）：
// 中断（Ctrl+C/Esc）时只保存已确认的部分，未检测的 IP 保持 0 并被忽略，
// 绝不会被误判为"不可用"写入黑名单。
const (
	wsCheckPending int8 = 0 // 未检测（中断时未处理/在途拨号被取消）
	wsCheckOK      int8 = 1 // 检测通过（WS 可用）
	wsCheckBad     int8 = 2 // 检测失败（403 或连接失败）
)

// wsCheckTimeout WS 可用性检测的总超时：覆盖 TCP 拨号 + TLS 握手 + WS 升级。
// 拨号阶段另有 wsDialTimeout 单独约束；若对端在 TLS 握手/WS 升级阶段停滞，
// 无总超时的握手会无限阻塞（卡死 RunDeepTest 的 worker 或串行的 CheckWSConnections）。
const wsCheckTimeout = 10 * time.Second

// wsDialTimeout WS 检测 TCP 拨号阶段的超时（仅约束拨号，握手/升级由 wsCheckTimeout 兜底）。
const wsDialTimeout = 3 * time.Second

// wsDialAddress 构造 WS 检测的 TCP 拨号地址：固定 443 端口。
// 必须用 net.JoinHostPort 而非字符串拼接 ip+":443"：IPv6 字面量
// （如 2001:db8::1）直接拼接会产生 "2001:db8::1:443" 这类冒号过多的
// 非法地址，net.Dial 报 "too many colons in address"，导致 IPv6 节点
// 被系统性误判为不可用（并经 SaveNotWork 写入黑名单影响后续扫描）。
// scanIPWithSNI/testSpeed 均已正确使用 net.JoinHostPort，此处与其保持一致。
func wsDialAddress(ip string) string {
	return net.JoinHostPort(ip, "443")
}

// wsURL 构造 WS 检测的目标 URL。IPv6 字面量主机名必须加方括号
// （wss://[2001:db8::1]/ws），否则 "wss://2001:db8::1/ws" 是非法 URL，
// url.Parse 直接失败。普通域名主机名原样拼接。
func wsURL(hostName, wsPath string) string {
	if strings.Contains(hostName, ":") {
		hostName = "[" + hostName + "]"
	}
	return "wss://" + hostName + wsPath
}

// checkWSAvailability 检测单个 IP 的 WS 可用性（入口：解析 host 后委托）。
// 批量场景（RunDeepTest）已预解析主机名时改用 checkWSAvailabilityWithHost，
// 避免每 IP 重复 url.Parse（P2 优化）。
//
// 返回值 (ok, err) 区分两类失败：
//   - err != nil：配置错误（Host/WS 路径非法）——确定性失败，调用方必须
//     中止批量检测并作为函数错误返回，绝不能记为"节点不可用"（否则全部
//     地址会被写入黑名单，全量误拉黑）；
//   - ok=false 且 err=nil：网络/检测失败（拨号被拒、TLS/升级失败、403 等）
//     ——黑名单候选。
func (c *ScanConfig) checkWSAvailability(ctx context.Context, ip string, host string) (bool, error) {
	// 提取不含端口的主机名用于 TLS SNI；连接固定 443，WS URL 也用该主机名
	hostName, err := extractHost(host)
	if err != nil {
		return false, fmt.Errorf("解析 Host 失败: %w", err)
	}
	return c.checkWSAvailabilityWithHost(ctx, ip, hostName)
}

// checkWSAvailabilityWithHost 是 checkWSAvailability 的内部实现：
// hostName 为已预解析的不含端口主机名。ctx 为调用方上下文（扫描/WS 检测
// 的取消源）：拨号 ctx 派生自它，Ctrl+C/Esc 取消父 ctx 时进行中的拨号
// 立即失败，而不是等满 wsCheckTimeout。
// 返回值语义同 checkWSAvailability：err != nil 为配置错误，不得映射为
// "节点不可用"。
func (c *ScanConfig) checkWSAvailabilityWithHost(ctx context.Context, ip, hostName string) (bool, error) {
	// 防御性校验：WsConnect 会被直接拼接进 wss:// URL，
	// 必须确保其为安全纯路径，防止注入 query/fragment/userinfo 改变请求语义或劫持目标主机
	if c.WsConnect != "" && !IsValidWSPath(c.WsConnect) {
		return false, fmt.Errorf("WS 路径非法，拒绝发起连接: %q", c.WsConnect)
	}

	// 统一校验策略：直连测速 IP 但 SNI 设为目标域名，证书校验正常进行，
	// 与 scanIPWithSNI/testSpeed 保持一致（均不跳过证书校验，避免 MITM）。
	// 必须用 NetDialContext 而非 NetDial：gorilla/websocket 只在设置了
	// NetDialContext 时才把 ctx 传给拨号函数，NetDial 会丢弃 ctx，导致
	// TCP 拨号阶段无法响应 Ctrl+C/Esc 取消（只能等满 wsDialTimeout）。
	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{ServerName: hostName},
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: wsDialTimeout}
			return d.DialContext(ctx, network, wsDialAddress(ip))
		},
	}

	// 尝试建立连接：接收 conn 和 resp。
	// 使用 DialContext 传入带总超时的 ctx（派生自调用方 ctx），确保 TLS 握手/
	// WS 升级阶段对端停滞时也能超时返回，不会永久挂起；调用方 ctx 被取消
	// （Ctrl+C）时进行中的拨号也会立即失败，而不是等满 wsCheckTimeout。
	dialCtx, dialCancel := context.WithTimeout(ctx, wsCheckTimeout)
	defer dialCancel()
	conn, resp, err := dialer.DialContext(dialCtx, wsURL(hostName, c.WsConnect), nil)
	if err != nil {
		// 1. 当 err != nil 且有 HTTP 响应（如 403/502 等）时，必须关闭 Body 释放连接资源
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		if conn != nil {
			conn.Close()
		}
		// 网络/检测失败（黑名单候选），不是配置错误
		return false, nil
	}

	// 2. 当连接成功（err == nil）时，因为这只是检测，必须立即关闭 conn，防止连接泄漏！
	conn.Close()
	return true, nil
}

// speedTestResult 封装单个 IP 的测速结果，供 WS 检查与测速并发时接收。
type speedTestResult struct {
	speed   float64
	elapsed time.Duration
	err     error
}

// runSpeedWithWS 并发执行 WS 检查与测速：wsCheck 与 runSpeed 同时启动，
// 总耗时取两者最大值而非相加。wsCheck 返回 false 时立即 cancelSpeed，
// 取消测速并跳过该 IP（wsBlocked=true），避免对被封锁 IP 消耗带宽。
// wsCheck 返回配置错误（err != nil）时同样取消测速，并把该错误原样返回
// （wsBlocked=false）——配置错误不得当作"WS 被封锁"处理（否则会被误写
// 入黑名单），调用方按普通错误分支处理。
// elapsed 为测速下载耗时（供调用方并入成功日志单行输出）。
func runSpeedWithWS(ctx context.Context, wsCheck func() (bool, error), runSpeed func(context.Context) (float64, time.Duration, error)) (speed float64, elapsed time.Duration, err error, wsBlocked bool) {
	speedCtx, cancelSpeed := context.WithCancel(ctx)
	defer cancelSpeed()

	speedCh := make(chan speedTestResult, 1)
	go func() {
		s, e, err := runSpeed(speedCtx)
		speedCh <- speedTestResult{speed: s, elapsed: e, err: err}
	}()

	wsOK := true
	if wsCheck != nil {
		ok, cerr := wsCheck()
		if cerr != nil {
			// 配置错误：取消测速并返回错误本身，wsBlocked=false（不写黑名单）
			cancelSpeed()
			<-speedCh
			return 0, 0, cerr, false
		}
		wsOK = ok
		if !wsOK {
			// WS 被封锁：立即停止测速，释放连接与带宽
			cancelSpeed()
		}
	}

	sr := <-speedCh
	if !wsOK {
		return 0, 0, nil, true
	}
	return sr.speed, sr.elapsed, sr.err, false
}

// runSpeedWithWSCheck 并发执行 WS 可用性检查与下载测速（见 runSpeedWithWS）。
// u/hostDomain 为调用方预解析的测速目标（P2 优化，避免每 IP 重复 url.Parse），
// transport 为同批共享的测速传输层（P1 优化，连接池按 IP 分键不会串用），
// 生命周期由调用方（RunDeepTest）管理。
func (c *ScanConfig) runSpeedWithWSCheck(ctx context.Context, ip string, u *url.URL, hostDomain string, speedTimeout time.Duration, transport *http.Transport, l types.Logger) (speed float64, elapsed time.Duration, err error, wsBlocked bool) {
	if c.WsConnect == "" {
		// 未启用 WS 检查：走原有直接测速路径，避免额外协程/通道开销
		speed, elapsed, err := testSpeed(ctx, ip, u, hostDomain, speedTimeout, l, transport)
		return speed, elapsed, err, false
	}
	return runSpeedWithWS(ctx, func() (bool, error) {
		return c.checkWSAvailabilityWithHost(ctx, ip, hostDomain)
	}, func(speedCtx context.Context) (float64, time.Duration, error) {
		return testSpeed(speedCtx, ip, u, hostDomain, speedTimeout, l, transport)
	})
}

// CheckWSConnections 检测已有结果文件中 WS 连接的可用性。
// 检测结果仅输出日志：可用 IP 打印 [√]，不可用 IP 打印 [X] 并按
// BlacklistPath 配置写入黑名单（为空时跳过写入并提示）；未检测的 IP
// 被忽略——不得被误判为失效。ctx 是取消源（Ctrl+C/Esc）：取消后立即
// 停止检测，已确认的部分照常汇总（不可用 → 黑名单），未检测的忽略。
// 返回包装 context.Canceled 的错误。
func (c *ScanConfig) CheckWSConnections(ctx context.Context, domain string, okPath string, resultPath string, l types.Logger) error {
	// 入口校验：WsConnect 会被直接拼接进 wss:// URL，必须是安全纯路径。
	// CLI 路径已由 Check() 清洗，但本方法是导出 API，可能被直接以非法
	// 路径调用——届时 checkWSAvailability 会对每个 IP 返回 false，批量
	// 检测后全部写入黑名单（全量误拉黑）。必须在入口拒绝，而非逐 IP
	// 静默失败。
	if c.WsConnect == "" || !IsValidWSPath(c.WsConnect) {
		return fmt.Errorf("WS 路径无效（仅允许以 / 开头的纯 ASCII 路径，百分号转义须为合法 %%XX，不能包含 ? # @ \\ 空白、控制字符或非 ASCII 字符）: %q", c.WsConnect)
	}

	// 入口校验：domain 是 WS 检测的目标主机（TLS SNI）。非法时
	// checkWSAvailability 会对每个 IP 返回配置错误——与非法 WS 路径同样
	// 存在全量误拉黑风险，必须在启动 worker 前作为函数错误拒绝。
	if _, err := extractHost(domain); err != nil {
		return fmt.Errorf("测试地址 %q 无效: %w", domain, err)
	}

	// 1. 设置默认值逻辑：与 cmd 传入的默认值同源（scanner.Default* 常量），
	// 避免两套默认值漂移导致直接调用时读取到与 CLI 不同的文件。
	if okPath == "" {
		okPath = DefaultJsonPath
	}
	if resultPath == "" {
		resultPath = DefaultOutPrefix + ".json"
	}

	// 2. 读取并合并地址
	ipSet := make(map[string]struct{}) // 用于去重

	if dir, err := os.Getwd(); err == nil {
		l.WriteLog(fmt.Sprintf("当前工作目录: %s\n", dir))
	}

	paths := []string{okPath, resultPath}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			l.WriteLog(fmt.Sprintf("跳过无法读取的文件: %s\n", path))
			continue
		}

		var entries []types.IPAddr
		if err := json.Unmarshal(data, &entries); err != nil {
			l.WriteLog(fmt.Sprintf("解析文件 %s 失败: %v\n", path, err))
			continue
		}

		for _, entry := range entries {
			addr := strings.TrimSpace(entry.Address)
			if addr == "" {
				continue
			}
			// 结果文件可能被手工编辑或来自旧版本输出，条目未必是纯 IP：
			// 带端口的地址（如 "1.2.3.4:8080"）经 wsDialAddress 的
			// JoinHostPort 会拼出 "[1.2.3.4:8080]:443" 这类非法拨号地址，
			// CIDR（如 "1.2.3.0/24"）同样不是可拨号地址，
			// 必须在入口拒绝，而不是留给拨号阶段报晦涩错误。
			if net.ParseIP(addr) == nil {
				l.WriteLog(fmt.Sprintf("跳过非法地址条目 %q（仅支持纯 IP 地址，不允许带端口或 CIDR）\n", addr))
				continue
			}
			ipSet[addr] = struct{}{}
		}
	}

	if len(ipSet) == 0 {
		return fmt.Errorf("没有从指定文件中读取到任何有效地址")
	}

	l.WriteLog(fmt.Sprintf("共加载 %d 个唯一 IP，开始检测目标 [%s] 的 WS 可用性...\n", len(ipSet), domain))

	// 3. 执行检测（map 遍历顺序随机，先排序保证输出与黑名单写入顺序稳定）
	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	// 有界并发检测：串行逐个 IP 检测时每个最多 3s 拨号 + 握手，数百 IP 极慢。
	// worker 数取 min(wsCheckWorkers, IP 数)，结果按原索引写回，
	// 保证输出与黑名单写入顺序仍与排序后的 ips 一致。
	// ctx 取消（Ctrl+C/Esc）时 worker 与派发协程立即退出：进行中的拨号因
	// dialCtx 派生自 ctx 也会即刻失败，整个分支不再空转跑完剩余 IP。
	//
	// 内部检测上下文 checkCtx：发生配置错误（Host/WS 路径非法——入口已拦截，
	// 此处为防御性兜底）时取消它，立即停止其余 worker：配置错误是确定性
	// 失败，继续检测剩余 IP 没有意义，且其结果绝不能写入黑名单。
	checkCtx, cancelCheck := context.WithCancel(ctx)
	defer cancelCheck()

	workers := min(wsCheckWorkers, len(ips))
	results := make([]int8, len(ips)) // 三态：0=未检测 1=可用 2=不可用
	jobs := make(chan int, workers)
	var wg sync.WaitGroup
	var cfgErr error
	var cfgMu sync.Mutex
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				// ctx/checkCtx 已取消：立即退出，不再领取新任务
				select {
				case <-checkCtx.Done():
					return
				default:
				}
				ok, cerr := c.checkWSAvailability(checkCtx, ips[idx], domain)
				// 拨号失败可能是 ctx 取消导致（dialCtx 派生自 ctx，
				// 取消即刻失败），此时不得记为"不可用"——该 IP 实际
				// 未被确认失效，保持 wsCheckPending 让汇总阶段忽略。
				if checkCtx.Err() != nil {
					return
				}
				if cerr != nil {
					// 配置错误（非网络失败）：记录首个错误并取消全部
					// worker，中止整个检测——不得记为"节点不可用"
					// 写入黑名单（否则全部地址被误拉黑）。
					cfgMu.Lock()
					if cfgErr == nil {
						cfgErr = cerr
					}
					cfgMu.Unlock()
					cancelCheck()
					return
				}
				if ok {
					results[idx] = wsCheckOK
				} else {
					results[idx] = wsCheckBad
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for idx := range ips {
			// ctx/checkCtx 取消时派发协程同步退出，避免 worker 已退出后
			// 永久阻塞在 jobs <- idx（协程泄漏）
			select {
			case jobs <- idx:
			case <-checkCtx.Done():
				return
			}
		}
	}()
	wg.Wait()

	// 配置错误路径：中止整个检测，不汇总、不写黑名单——配置错误是确定性
	// 失败，检测结果没有诊断价值，写入黑名单会把全部地址误拉黑。
	if cfgErr != nil {
		return fmt.Errorf("WS 检测配置错误（未写入任何黑名单）: %w", cfgErr)
	}

	// 汇总：可用/不可用仅输出日志，不可用按 BlacklistPath 配置写入黑名单
	// （为空时跳过写入并提示），未检测 → 忽略。
	// 中断路径同样调用：已确认的部分照常汇总，未检测的部分不计入任何结果。
	valid, invalid, unchecked := finalizeWSResults(ips, results, c.BlacklistPath, l)

	// ctx 已取消（Ctrl+C/Esc）：返回中断错误，调用方据此提示用户。
	if err := ctx.Err(); err != nil {
		l.WriteLog(fmt.Sprintf("WS 检测被中断：可用 %d 个、不可用 %d 个、未检测 %d 个（已忽略）\n",
			valid, invalid, unchecked))
		return fmt.Errorf("WS 检测被取消: %w", err)
	}

	return nil
}

// finalizeWSResults 汇总三态检测结果：
// wsCheckOK → 仅输出日志；wsCheckBad → 写入黑名单（SaveNotWork，
// blacklistPath 为空时跳过写入并提示，黑名单功能关闭的默认语义）；
// wsCheckPending（未检测）→ 忽略，绝不写入任何文件。
// 返回可用/不可用数量与忽略的未检测数量。
func finalizeWSResults(ips []string, results []int8, blacklistPath string, l types.Logger) (valid, invalid, unchecked int) {
	var invalidIPs []types.IPAddr
	for i, ip := range ips {
		switch results[i] {
		case wsCheckOK:
			l.WriteLog(fmt.Sprintf("[√] IP %s 可用\n", ip))
			valid++
		case wsCheckBad:
			l.WriteLog(fmt.Sprintf("[X] IP %s 不可用 (403 或连接失败)\n", ip))
			invalidIPs = append(invalidIPs, types.IPAddr{Address: ip}) // 记录失败者
			invalid++
		default:
			// 未检测（中断路径）：忽略，不写任何文件
			unchecked++
		}
	}

	if blacklistPath != "" {
		SaveNotWork(blacklistPath, invalidIPs, l)
	} else if len(invalidIPs) > 0 {
		l.WriteLog(fmt.Sprintf("黑名单未启用（未指定 --blacklist-path），%d 个不可用 IP 未写入黑名单\n", len(invalidIPs)))
	}
	return valid, invalid, unchecked
}

// SaveNotWork 把检测失败的地址写入黑名单文件 path（--blacklist-path 指定）。
// path 为空时不写入（黑名单功能关闭的默认语义）。
// 包级函数：不依赖 ScanConfig 的任何字段。
func SaveNotWork(path string, invalidIPs []types.IPAddr, l types.Logger) {
	if path == "" || len(invalidIPs) == 0 {
		return
	}

	addrs := make([]string, 0, len(invalidIPs))
	for _, item := range invalidIPs {
		if addr := strings.TrimSpace(item.Address); addr != "" {
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 {
		return
	}

	added, pruned, total, err := notwork.Add(path, addrs, time.Now())
	if err != nil {
		l.WriteLog(fmt.Sprintf("保存黑名单失败: %v\n", err))
		return
	}
	if added == 0 && pruned == 0 {
		return
	}
	l.WriteLog(fmt.Sprintf("已更新 %s: 新增 %d 个失效 IP，清理/淘汰 %d 条（当前 %d 条）\n",
		path, added, pruned, total))
}
