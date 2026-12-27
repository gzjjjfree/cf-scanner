package scanner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/gzjjjfree/cf-scanner/v2/internal/types"
)

// ---------------------------------------------------------------------------
// checkWSAvailability：URL 构造与校验防线
// ---------------------------------------------------------------------------

// TestCheckWSAvailability_RejectsInvalidWSPath 表驱动验证 WsConnect 注入防线：
// WsConnect 会被直接拼接进 "wss://"+host+path 的 URL，以下注入变形都必须在
// 拨号之前被拒绝（纯校验路径，不触网）。配置错误必须返回 error（而非映射为
// "节点不可用"），否则批量检测会把全部地址写入黑名单。
func TestCheckWSAvailability_RejectsInvalidWSPath(t *testing.T) {
	tests := []struct {
		name      string
		wsConnect string
	}{
		{"缺少前导斜杠", "ws"},
		{"协议相对路径劫持", "//evil.com/ws"},
		{"注入 query", "/ws?redirect=http://evil.com"},
		{"注入 fragment", "/ws#frag"},
		{"userinfo 劫持", "@evil.com"},
		{"路径内 userinfo", "/ws@evil.com"},
		{"反斜杠", "/ws\\path"},
		{"含空格", "/ws path"},
		{"含控制字符", "/ws\x01"},
		{"含 DEL 字符", "/ws\x7f"},
		{"非法百分号转义", "/%zz"},
		{"尾部孤立百分号", "/ws%"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ScanConfig{WsConnect: tt.wsConnect}
			ok, err := c.checkWSAvailability(context.Background(), "127.0.0.1", "example.com")
			if ok || err == nil {
				t.Errorf("非法 WS 路径 %q 应被拒绝（返回配置错误），got (%v, %v)", tt.wsConnect, ok, err)
			}
		})
	}
}

// TestCheckWSAvailability_InvalidHost 表驱动验证非法域名在提取 SNI 主机名
// 失败时返回配置错误（纯校验路径，不触网）——配置错误不得映射为
// "节点不可用"，否则批量检测会把全部地址写入黑名单。
func TestCheckWSAvailability_InvalidHost(t *testing.T) {
	tests := []struct {
		name string
		host string
	}{
		{"空域名", ""},
		{"未闭合 IPv6", "http://[::1"},
		{"非法端口", "example.com:badport"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ScanConfig{WsConnect: "/ws"}
			ok, err := c.checkWSAvailability(context.Background(), "127.0.0.1", tt.host)
			if ok || err == nil {
				t.Errorf("非法域名 %q 应被拒绝（返回配置错误），got (%v, %v)", tt.host, ok, err)
			}
		})
	}
}

// TestCheckWSAvailability_UnreachableIP 验证不可达 IP 的 WS 检测返回
// (false, nil)：网络失败是黑名单候选，但不是配置错误（err 必须为 nil）。
// 127.0.0.1:443 无监听时拨号立即被拒绝；即便本机恰好有服务监听 443，
// 非 WS 服务或证书不匹配也会使握手/升级失败，两种情况都应返回 false。
func TestCheckWSAvailability_UnreachableIP(t *testing.T) {
	c := ScanConfig{WsConnect: "/ws"}
	ok, err := c.checkWSAvailability(context.Background(), "127.0.0.1", "example.com")
	if ok || err != nil {
		t.Fatalf("不可达 IP 的 WS 检测应返回 (false, nil)，got (%v, %v)", ok, err)
	}
}

// TestCheckWSAvailability_WSUpgradeSuccess 验证 WS 升级成功时返回 true。
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestCheckWSAvailability_WSUpgradeSuccess(t *testing.T) {
	upgrader := websocket.Upgrader{}
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn.Close()
	}))

	c := ScanConfig{WsConnect: "/ws"}
	ok, err := c.checkWSAvailability(context.Background(), "127.0.0.1", "example.com")
	if !ok || err != nil {
		t.Fatalf("WS 升级成功应返回 (true, nil)，got (%v, %v)", ok, err)
	}
}

// TestCheckWSAvailability_ServerRejects 验证服务端返回 403（非 WS 升级响应）
// 时返回 false，且该路径会关闭 resp.Body 释放连接资源。
func TestCheckWSAvailability_ServerRejects(t *testing.T) {
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))

	c := ScanConfig{WsConnect: "/ws"}
	ok, err := c.checkWSAvailability(context.Background(), "127.0.0.1", "example.com")
	if ok || err != nil {
		t.Fatalf("服务端拒绝（403）时 WS 检测应返回 (false, nil)，got (%v, %v)", ok, err)
	}
}

// ---------------------------------------------------------------------------
// RunScanPool / RunDeepTest 冒烟测试
// ---------------------------------------------------------------------------

// startDelayedTLSOn443 在 127.0.0.1:443 启动延迟 delay 才完成握手的 TLS 监听，
// 用于确定性构造"连通但延迟超标"场景（握手耗时必然 ≥ delay）。
// 与 startTLSOn443 相同：非特权环境绑定失败时跳过用例。
func startDelayedTLSOn443(t *testing.T, delay time.Duration) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:443")
	if err != nil {
		t.Skipf("无法绑定 127.0.0.1:443（需要特权），跳过该用例: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // 监听器已关闭
			}
			go func() {
				time.Sleep(delay) // 延迟握手，使测得延迟超过阈值
				tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{testTLSCert}})
				_ = tlsConn.Handshake()
				tlsConn.Close()
			}()
		}
	}()
}

// TestRunScanPool_FiltersUnreachableIPs 验证扫描池只保留通过 TCP+TLS 探测
// 且延迟达标的 IP，并按延迟排序。127.0.0.2:443 无监听（拨号被拒）应被过滤。
// 握手成功但延迟超标的 IP 同样被过滤（见 TestRunScanPool_FiltersLatencyExceededIPs）。
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestRunScanPool_FiltersUnreachableIPs(t *testing.T) {
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	l := &testLogger{}
	// worker 数/域名/延迟阈值均取自 conf（单一来源，不重复传参）
	results, err := RunScanPool(context.Background(), ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: 10000}, [][]string{{"127.0.0.1", "127.0.0.2"}}, 2, l)
	if err != nil {
		t.Fatalf("合法域名不应返回错误: %v", err)
	}
	if len(results) != 1 || results[0].IP != "127.0.0.1" {
		t.Fatalf("应只保留可达的 127.0.0.1, got %+v", results)
	}
	if !results[0].IsSuccess {
		t.Fatal("保留的结果应为成功项")
	}
}

// TestRunScanPool_FiltersLatencyExceededIPs 验证延迟过滤仍然生效：
// 握手成功但延迟超标的 IP（IsSuccess=false）不进入结果，不交给深度测速。
// 服务器延迟 50ms 完成握手，MaxLatency=1ms 确保延迟必然超标
// （RunScanPool 仅兜底 <=0 与溢出值）。
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestRunScanPool_FiltersLatencyExceededIPs(t *testing.T) {
	startDelayedTLSOn443(t, 50*time.Millisecond)

	l := &testLogger{}
	results, err := RunScanPool(context.Background(),
		ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: 1, ScanTimeout: 5},
		[][]string{{"127.0.0.1"}}, 1, l)
	if err != nil {
		t.Fatalf("合法域名不应返回错误: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("延迟超标的 IP 不应保留, got %+v", results)
	}
}

// L4 回归保护：测试地址非法时 RunScanPool 必须返回错误（而非静默 nil），
// 调用方据此区分"无效域名终止"与"无 IP 通过测试"，避免误报网络诊断结论。
func TestRunScanPool_InvalidDomainReturnsError(t *testing.T) {
	l := &testLogger{}
	results, err := RunScanPool(context.Background(), ScanConfig{NThreads: 2, SniDomain: ""}, [][]string{{"127.0.0.1"}}, 1, l)
	if err == nil {
		t.Fatal("非法域名应返回错误")
	}
	if results != nil {
		t.Fatalf("错误路径应返回 nil 结果, got %+v", results)
	}
	if !l.contains("扫描终止") {
		t.Fatalf("应通过 logger 输出终止原因, got: %v", l.msgs)
	}
}

// L2 回归保护：RunScanPool 是导出 API，直接调用方传 NThreads=0（未经
// Check() 钳制）时不得泄漏投放协程——旧实现无 worker 启动，投放协程填满
// 200 缓冲后永久阻塞在 jobs <- ip，函数永不返回。兜底为默认 100 并告警。
// 任务数超过缓冲（250 > 200）才能复现旧实现的死锁路径。
func TestRunScanPool_ZeroThreadsFallsBackToDefault(t *testing.T) {
	l := &testLogger{}

	// 250 个不可达 IP（TEST-NET-3，拨号超时），ScanTimeout=1s：
	// 兜底后 100 worker 约 3 批完成；无兜底则投放协程阻塞、永不返回。
	var ips []string
	for i := range 250 {
		ips = append(ips, fmt.Sprintf("203.0.113.%d", i%254+1))
	}

	done := make(chan error, 1)
	go func() {
		_, err := RunScanPool(context.Background(),
			ScanConfig{NThreads: 0, SniDomain: "example.com", MaxLatency: 100, ScanTimeout: 1},
			[][]string{ips}, 250, l)
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("合法域名不应返回错误: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("NThreads=0 应兜底为默认值并正常完成，实际阻塞（投放协程泄漏）")
	}

	if !l.contains("已使用默认值 100") {
		t.Fatalf("应通过 logger 输出兜底告警, got: %v", l.msgs)
	}
}

// L2 回归保护：RunScanPool 是导出 API，直接调用方传极大 MaxLatency（未经
// Check() 钳制 ≤2000）时，scanIPWithSNI 的 latency*1000 溢出为负数，所有
// IP 都被判为"延迟超标"（IsSuccess 全为 false）。兜底钳制到最大不溢出值。
// 告警断言不依赖服务器（不可达 IP 也会触发钳制告警）；IsSuccess 标记断言
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestRunScanPool_MaxLatencyOverflowClamped(t *testing.T) {
	// 无条件部分：钳制告警与 IP 是否可达无关
	l := &testLogger{}
	if _, err := RunScanPool(context.Background(),
		ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: math.MaxInt64, ScanTimeout: 1},
		[][]string{{"192.0.2.1"}}, 1, l); err != nil {
		t.Fatalf("合法域名不应返回错误: %v", err)
	}
	if !l.contains("已钳制") {
		t.Fatalf("应通过 logger 输出钳制告警, got: %v", l.msgs)
	}

	// 特权部分：钳制后可达 IP 应标记 IsSuccess=true
	//（旧实现 latency*1000 溢出为负，所有 IP 被判超标）
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	l2 := &testLogger{}
	results, err := RunScanPool(context.Background(),
		ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: math.MaxInt64, ScanTimeout: 1},
		[][]string{{"127.0.0.1"}}, 1, l2)
	if err != nil {
		t.Fatalf("合法域名不应返回错误: %v", err)
	}
	if len(results) != 1 || results[0].IP != "127.0.0.1" {
		t.Fatalf("钳制后可达 IP 应保留, got %+v", results)
	}
	if !results[0].IsSuccess {
		t.Fatal("钳制后延迟达标项应标记 IsSuccess=true")
	}
}

// L2 回归保护：直接调用方传 MaxLatency <= 0（未经 Check() 钳制）时，
// latencyUs > latency*1000 恒真，所有 IP 都被判为"延迟超标"。兜底为
// Check() 的默认值 200 并告警。告警断言不依赖服务器；IsSuccess 标记断言
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestRunScanPool_NonPositiveMaxLatencyFallsBackToDefault(t *testing.T) {
	// 无条件部分：兜底告警与 IP 是否可达无关
	l := &testLogger{}
	if _, err := RunScanPool(context.Background(),
		ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: 0, ScanTimeout: 1},
		[][]string{{"192.0.2.1"}}, 1, l); err != nil {
		t.Fatalf("合法域名不应返回错误: %v", err)
	}
	if !l.contains("已使用默认值 200ms") {
		t.Fatalf("应通过 logger 输出兜底告警, got: %v", l.msgs)
	}

	// 特权部分：兜底后可达 IP 应标记 IsSuccess=true
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	l2 := &testLogger{}
	results, err := RunScanPool(context.Background(),
		ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: 0, ScanTimeout: 1},
		[][]string{{"127.0.0.1"}}, 1, l2)
	if err != nil {
		t.Fatalf("合法域名不应返回错误: %v", err)
	}
	if len(results) != 1 || results[0].IP != "127.0.0.1" {
		t.Fatalf("兜底后可达 IP 应保留, got %+v", results)
	}
	if !results[0].IsSuccess {
		t.Fatal("兜底后延迟达标项应标记 IsSuccess=true")
	}
}

// TestRunScanPool_FillsProgressBarOnCancel 验证中断路径进度条补齐：
// ctx 已取消时投放/worker 立即退出，未处理的任务不会执行 bar.Add(1)，
// 剩余计数必须被补齐，最终渲染显示 100%，让用户能区分"已停止"
// 与"卡住"。
func TestRunScanPool_FillsProgressBarOnCancel(t *testing.T) {
	l := &testLogger{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 已取消：投放与 worker 立即退出

	ips := [][]string{{"192.0.2.1", "192.0.2.2", "192.0.2.3"}}
	if _, err := RunScanPool(ctx, ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: 100, ScanTimeout: 1}, ips, 3, l); err != nil {
		t.Fatalf("合法域名不应返回错误: %v", err)
	}

	// 未补齐时 worker 立即退出、进度停留在 0%；补齐后最终渲染为 100%
	if !l.contains("100%") {
		t.Fatalf("进度条应补齐为满进度 (100%%)，实际日志: %v", l.msgs)
	}
}

// TestRunDeepTest_FillsProgressBarOnCancel 验证深度测速中断路径同样补齐
// 进度条，并输出手动停止提示（不写黑名单——未测速的 IP 不得被误判失效）。
func TestRunDeepTest_FillsProgressBarOnCancel(t *testing.T) {
	l := &testLogger{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	candidates := []types.FinalResult{
		{IP: "192.0.2.1", Latency: "1ms", RawLatency: 1},
		{IP: "192.0.2.2", Latency: "2ms", RawLatency: 2},
		{IP: "192.0.2.3", Latency: "3ms", RawLatency: 3},
	}
	out := RunDeepTest(ctx, ScanConfig{SniDomain: "example.com", MinSpeed: 5}, 2, candidates, l)
	if len(out) != 0 {
		t.Fatalf("取消后应返回空结果，实际 %+v", out)
	}
	// 未补齐时 worker 立即退出、进度停留在 0%；补齐后最终渲染为 100%
	if !l.contains("100%") {
		t.Fatalf("进度条应补齐为满进度 (100%%)，实际日志: %v", l.msgs)
	}
	if !l.contains("深度测速已手动停止") {
		t.Fatalf("应输出手动停止提示，实际日志: %v", l.msgs)
	}
}

// TestFinalizeDeepTest_SavesBlacklistOnCancel 验证中断路径（ctx 取消，
// Ctrl+C/Esc）下已确认失效的 IP 照常写入黑名单，并输出手动停止提示。
// invalidIPs 只含已确认 WS 被封锁的 IP（未测速项不在其中），中断时保存
// 是安全的——与 CheckWSConnections 的中断汇总语义一致，避免本轮已确认
// 的失效 IP 丢失、下次扫描重复探测。
func TestFinalizeDeepTest_SavesBlacklistOnCancel(t *testing.T) {
	notworkPath := filepath.Join(t.TempDir(), "notwork.json")

	l := &testLogger{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 模拟 Ctrl+C/Esc 中断

	invalidIPs := []types.IPAddr{{Address: "127.0.0.2"}}
	finalizeDeepTest(ctx, ScanConfig{BlacklistPath: notworkPath}, invalidIPs, l)

	if !l.contains("深度测速已手动停止") {
		t.Fatalf("应输出手动停止提示，实际日志: %v", l.msgs)
	}

	// 核心断言：中断路径下已确认失效的 IP 仍被写入黑名单
	data, err := os.ReadFile(notworkPath)
	if err != nil {
		t.Fatalf("中断路径应保存黑名单，读取失败: %v（日志: %v）", err, l.msgs)
	}
	if !strings.Contains(string(data), "127.0.0.2") {
		t.Errorf("黑名单应包含已确认失效的 IP 127.0.0.2: %s", data)
	}
}

// TestFinalizeDeepTest_BlacklistDisabledOnCancel 验证黑名单关闭（默认语义）
// 且中断路径时：不创建任何黑名单文件，日志提示未启用及未写入数量。
func TestFinalizeDeepTest_BlacklistDisabledOnCancel(t *testing.T) {
	// 回归保护：关闭时不得创建 cwd 下 notwork.json（连同锁文件）
	const notworkPath = "notwork.json"
	_, preErr := os.Stat(notworkPath)
	preExists := preErr == nil
	defer func() {
		if !preExists {
			_ = os.Remove(notworkPath)
			_ = os.Remove(notworkPath + ".lock")
		}
	}()

	l := &testLogger{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	invalidIPs := []types.IPAddr{{Address: "203.0.113.5"}}
	finalizeDeepTest(ctx, ScanConfig{BlacklistPath: ""}, invalidIPs, l)

	if _, err := os.Stat(notworkPath); !os.IsNotExist(err) {
		t.Fatalf("黑名单关闭时不应创建 %s（stat err = %v）", notworkPath, err)
	}
	if !l.contains("黑名单未启用") || !l.contains("深度测速已手动停止") {
		t.Errorf("日志应提示黑名单未启用与手动停止, got: %v", l.msgs)
	}
}

// TestRunDeepTest_KeepsFastestCandidates 验证深度测速只保留测速通过且达到
// 最低速率的 IP，并按速度排序。127.0.0.2 测速失败应被过滤。
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestRunDeepTest_KeepsFastestCandidates(t *testing.T) {
	payload := bytes.Repeat([]byte("s"), 512*1024)
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(payload)
	}))

	l := &testLogger{}
	candidates := []types.FinalResult{
		{IP: "127.0.0.1", Latency: "1ms", RawLatency: 1},
		{IP: "127.0.0.2", Latency: "2ms", RawLatency: 2},
	}
	out := RunDeepTest(context.Background(), ScanConfig{SniDomain: "example.com", MinSpeed: 0.001}, 1, candidates, l)
	if len(out) != 1 || out[0].IP != "127.0.0.1" {
		t.Fatalf("应只保留测速通过的 127.0.0.1, got %+v", out)
	}
	if out[0].DownloadMBs <= 0 {
		t.Fatalf("DownloadMBs = %v, 应大于 0", out[0].DownloadMBs)
	}
	if out[0].Latency != "1ms" {
		t.Fatalf("Latency = %q, 应携带第一阶段的延迟", out[0].Latency)
	}
}

// TestRunDeepTest_TestsAllCandidates 验证深度测速不再截断候选：扫描阶段
// 保留的全部达标 IP 都进入测速（旧实现只测延迟最优的前 outCount*3 个）。
// 5 个不可达候选、outCount=1：全部 5 个都应被测速（各输出一条"下载测速
// 异常"日志），且不产生结果。
func TestRunDeepTest_TestsAllCandidates(t *testing.T) {
	l := &testLogger{}
	var candidates []types.FinalResult
	for i := range 5 {
		candidates = append(candidates, types.FinalResult{
			IP:         fmt.Sprintf("192.0.2.%d", i+1),
			Latency:    "1ms",
			RawLatency: int64(i + 1),
			Connected:  true,
		})
	}
	out := RunDeepTest(context.Background(),
		ScanConfig{SniDomain: "example.com", MinSpeed: 5, SpeedTimeout: 1}, 1, candidates, l)
	if len(out) != 0 {
		t.Fatalf("不可达 IP 不应产生结果, got %+v", out)
	}
	if n := l.count("下载测速异常"); n != 5 {
		t.Fatalf("全部 5 个候选都应被测速（旧实现只测前 outCount*3=3 个）, 实际异常日志数 = %d, 日志: %v", n, l.msgs)
	}
}

// TestRunSpeedWithWS_CancelsSpeedWhenWSBlocked 验证 WS 检查失败时能立即取消
// 并发启动的测速，而不是等测速超时（避免对被封锁 IP 浪费带宽）。
func TestRunSpeedWithWS_CancelsSpeedWhenWSBlocked(t *testing.T) {
	start := time.Now()
	speedStarted := make(chan struct{})

	speed, _, err, blocked := runSpeedWithWS(
		context.Background(),
		func() (bool, error) { return false, nil },
		func(ctx context.Context) (float64, time.Duration, error) {
			close(speedStarted)
			<-ctx.Done()
			return 0, 0, ctx.Err()
		},
	)

	if !blocked {
		t.Fatal("WS 检查失败应返回 wsBlocked=true")
	}
	if err != nil {
		t.Fatalf("被 WS 拦截的 IP 不应返回测速错误: %v", err)
	}
	if speed != 0 {
		t.Fatalf("被 WS 拦截的 IP 不应返回测速结果: %v", speed)
	}
	select {
	case <-speedStarted:
	default:
		t.Fatal("测速应与 WS 检查并发启动")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("WS 封锁应立即取消测速，耗时 %v，未及时返回", elapsed)
	}
}

// TestRunSpeedWithWS_RunsConcurrently 验证 WS 检查与测速并发执行：
// 测速提前完成时总耗时以 WS 检查为准，而非二者相加。
func TestRunSpeedWithWS_RunsConcurrently(t *testing.T) {
	wsDone := make(chan struct{})
	var wsDoneAt time.Time
	var speedDoneAt time.Time

	speed, elapsed, err, blocked := runSpeedWithWS(
		context.Background(),
		func() (bool, error) {
			time.Sleep(300 * time.Millisecond)
			wsDoneAt = time.Now()
			close(wsDone)
			return true, nil
		},
		func(ctx context.Context) (float64, time.Duration, error) {
			time.Sleep(100 * time.Millisecond)
			speedDoneAt = time.Now()
			return 12.5, 100 * time.Millisecond, nil
		},
	)

	if blocked {
		t.Fatal("WS 检查通过不应返回 wsBlocked=true")
	}
	if err != nil {
		t.Fatalf("测速不应失败: %v", err)
	}
	if speed != 12.5 {
		t.Fatalf("speed = %v, want 12.5", speed)
	}
	if elapsed != 100*time.Millisecond {
		t.Fatalf("elapsed = %v, want 100ms", elapsed)
	}
	select {
	case <-wsDone:
	default:
		t.Fatal("WS 检查未完成")
	}
	if !speedDoneAt.Before(wsDoneAt) {
		t.Fatal("测速应与 WS 检查并发：测速完成不得晚于 WS 检查完成")
	}
}

// TestRunSpeedWithWS_NoSWSCheck 验证不启用 WS 时直接返回测速结果。
func TestRunSpeedWithWS_NoSWSCheck(t *testing.T) {
	speed, _, err, blocked := runSpeedWithWS(
		context.Background(),
		nil,
		func(context.Context) (float64, time.Duration, error) { return 8.5, 0, nil },
	)
	if blocked {
		t.Fatal("无 WS 检查不应返回 wsBlocked=true")
	}
	if err != nil {
		t.Fatalf("测速不应失败: %v", err)
	}
	if speed != 8.5 {
		t.Fatalf("speed = %v, want 8.5", speed)
	}
}

// ---------------------------------------------------------------------------
// IPv6 拨号地址与 WS URL 构造（回归保护）
// ---------------------------------------------------------------------------

// TestWsDialAddress_IPv6Regression 回归保护：IPv6 字面量必须生成
// "[addr]:443" 形式。旧实现 ip+":443" 对 IPv6 产生 "2001:db8::1:443"
// （冒号过多），net.Dial 报 "too many colons in address" 必然失败，
// 导致 IPv6 节点被系统性误判为不可用并写入 notwork.json 黑名单。
// 关键断言：结果必须能被 net.SplitHostPort 解析回原 IP + 443。
func TestWsDialAddress_IPv6Regression(t *testing.T) {
	cases := []struct {
		ip   string
		want string
	}{
		{"127.0.0.1", "127.0.0.1:443"},
		{"2001:db8::1", "[2001:db8::1]:443"},
		{"::1", "[::1]:443"},
		{"2400:cb00::1", "[2400:cb00::1]:443"},
	}
	for _, tc := range cases {
		got := wsDialAddress(tc.ip)
		if got != tc.want {
			t.Errorf("wsDialAddress(%q) = %q, want %q", tc.ip, got, tc.want)
		}
		host, port, err := net.SplitHostPort(got)
		if err != nil {
			t.Fatalf("wsDialAddress(%q) = %q 无法 SplitHostPort: %v", tc.ip, got, err)
		}
		if host != tc.ip || port != "443" {
			t.Errorf("SplitHostPort(%q) = %q/%q, want %q/443", got, host, port, tc.ip)
		}
	}
}

// TestWsURL_IPv6LiteralHost 验证 IPv6 字面量域名生成带方括号的合法
// wss URL（"wss://[2001:db8::1]/ws"）；普通域名主机名原样拼接。
// 旧实现直接拼接 "wss://"+hostName 对 IPv6 字面量产生非法 URL。
func TestWsURL_IPv6LiteralHost(t *testing.T) {
	cases := []struct{ host, path, want string }{
		{"example.com", "/ws", "wss://example.com/ws"},
		{"2001:db8::1", "/ws", "wss://[2001:db8::1]/ws"},
		{"::1", "/ws", "wss://[::1]/ws"},
	}
	for _, tc := range cases {
		got := wsURL(tc.host, tc.path)
		if got != tc.want {
			t.Errorf("wsURL(%q, %q) = %q, want %q", tc.host, tc.path, got, tc.want)
		}
		if _, err := url.Parse(got); err != nil {
			t.Errorf("wsURL(%q, %q) = %q 不是合法 URL: %v", tc.host, tc.path, got, err)
		}
	}
}

// TestCheckWSAvailability_IPv6Loopback 验证 IPv6 回环地址的 WS 检测
// 全链路：[::1]:443 上的 TLS + WS 升级成功应返回 true。
// 旧实现下拨号地址为 "::1:443"（非法），必然失败——本用例同时覆盖
// wsDialAddress 修复与 wsURL 构造。需要绑定 [::1]:443，非特权环境自动跳过。
func TestCheckWSAvailability_IPv6Loopback(t *testing.T) {
	upgrader := websocket.Upgrader{}
	startTLSOn443v6(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn.Close()
	}))

	c := ScanConfig{WsConnect: "/ws"}
	ok, err := c.checkWSAvailability(context.Background(), "::1", "example.com")
	if !ok || err != nil {
		t.Fatalf("IPv6 回环地址 WS 升级成功应返回 (true, nil)，got (%v, %v)（旧实现 ip+\":443\" 会因冒号过多拨号失败）", ok, err)
	}
}

// TestCheckWSAvailability_CanceledContext 验证已取消的 ctx 下 WS 检测立即
// 返回 (false, nil)：拨号 ctx 派生自调用方 ctx，取消后不会等满 wsCheckTimeout；
// 取消导致的失败是网络侧结果，不是配置错误。
func TestCheckWSAvailability_CanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := ScanConfig{WsConnect: "/ws"}
	ok, err := c.checkWSAvailability(ctx, "127.0.0.1", "example.com")
	if ok || err != nil {
		t.Fatalf("已取消的 ctx 下 WS 检测应返回 (false, nil)，got (%v, %v)", ok, err)
	}
}

// TestRunSpeedWithWS_ConfigErrorNotBlocked 验证 WS 检查返回配置错误时：
// 错误原样返回、wsBlocked=false（不得当作"WS 被封锁"写入黑名单），
// 且并发启动的测速被取消。
func TestRunSpeedWithWS_ConfigErrorNotBlocked(t *testing.T) {
	speedStarted := make(chan struct{})
	cfgErr := errors.New("WS 路径非法，拒绝发起连接")

	speed, _, err, blocked := runSpeedWithWS(
		context.Background(),
		func() (bool, error) { return false, cfgErr },
		func(ctx context.Context) (float64, time.Duration, error) {
			close(speedStarted)
			<-ctx.Done()
			return 0, 0, ctx.Err()
		},
	)

	if !errors.Is(err, cfgErr) {
		t.Fatalf("配置错误应原样返回，got %v", err)
	}
	if blocked {
		t.Fatal("配置错误不得返回 wsBlocked=true（否则会被误写入黑名单）")
	}
	if speed != 0 {
		t.Fatalf("配置错误不应返回测速结果: %v", speed)
	}
	select {
	case <-speedStarted:
	default:
		t.Fatal("测速应与 WS 检查并发启动")
	}
}

// TestCheckWSConnections_InvalidDomainReturnsError 验证非法测试地址（domain）
// 在启动 worker 前即作为函数错误返回：不得逐 IP 静默失败后把全部地址写入
// 黑名单（全量误拉黑）。
func TestCheckWSConnections_InvalidDomainReturnsError(t *testing.T) {
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok.json")
	resultPath := filepath.Join(dir, "result.json")

	entries := []types.IPAddr{{Address: "127.0.0.1"}, {Address: "127.0.0.2"}}
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("序列化测试条目失败: %v", err)
	}
	if err := os.WriteFile(okPath, data, 0644); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}

	// 回归保护：配置错误路径不得触发 SaveNotWork（写 cwd 下 notwork.json）
	const notworkPath = "notwork.json"
	_, preErr := os.Stat(notworkPath)
	preExists := preErr == nil
	defer func() {
		if !preExists {
			_ = os.Remove(notworkPath)
			_ = os.Remove(notworkPath + ".lock")
		}
	}()

	c := ScanConfig{WsConnect: "/ws", BlacklistPath: notworkPath}
	err = c.CheckWSConnections(context.Background(), "", okPath, resultPath, &testLogger{})
	if err == nil {
		t.Fatal("非法测试地址应返回错误")
	}
	if !strings.Contains(err.Error(), "无效") {
		t.Errorf("错误应指明测试地址无效: %v", err)
	}
	// 黑名单文件不得被创建：配置错误不是"节点不可用"
	if _, statErr := os.Stat(notworkPath); !os.IsNotExist(statErr) {
		t.Fatalf("配置错误路径不应写黑名单 %s（stat err = %v）", notworkPath, statErr)
	}
}

// TestCheckWSConnections_InvalidWSPathRejectsPercentEscape 回归保护：
// 非法百分号转义的 WS 路径（如 "/%zz"）必须在入口被拒绝——旧实现下它通过
// 字符校验，但每个 IP 的 URL 解析都失败，批量检测后全部地址被写入黑名单。
func TestCheckWSConnections_InvalidWSPathRejectsPercentEscape(t *testing.T) {
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok.json")
	resultPath := filepath.Join(dir, "result.json")

	data, err := json.Marshal([]types.IPAddr{{Address: "127.0.0.1"}})
	if err != nil {
		t.Fatalf("序列化测试条目失败: %v", err)
	}
	if err := os.WriteFile(okPath, data, 0644); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}

	const notworkPath = "notwork.json"
	_, preErr := os.Stat(notworkPath)
	preExists := preErr == nil
	defer func() {
		if !preExists {
			_ = os.Remove(notworkPath)
			_ = os.Remove(notworkPath + ".lock")
		}
	}()

	c := ScanConfig{WsConnect: "/%zz", BlacklistPath: notworkPath}
	err = c.CheckWSConnections(context.Background(), "example.com", okPath, resultPath, &testLogger{})
	if err == nil {
		t.Fatal("非法百分号转义的 WS 路径应被入口拒绝")
	}
	if _, statErr := os.Stat(notworkPath); !os.IsNotExist(statErr) {
		t.Fatalf("配置错误路径不应写黑名单 %s（stat err = %v）", notworkPath, statErr)
	}
}

// TestRunDeepTest_InvalidWsConnectDisablesCheck 验证 RunDeepTest 对非法
// WsConnect 的兜底：直接调用方未经 Check() 清洗时，本次运行禁用 WS 检测
// 并告警，不得把候选 IP 当作"WS 被封锁"写入黑名单。
func TestRunDeepTest_InvalidWsConnectDisablesCheck(t *testing.T) {
	dir := t.TempDir()
	notworkPath := filepath.Join(dir, "notwork.json")

	l := &testLogger{}
	candidates := []types.FinalResult{{IP: "192.0.2.1", Latency: "1ms", RawLatency: 1}}
	// 不可达 IP：测速失败走普通错误分支；WS 检测已被禁用，不会触发黑名单写入
	out := RunDeepTest(context.Background(),
		ScanConfig{SniDomain: "example.com", MinSpeed: 5, WsConnect: "/%zz", BlacklistPath: notworkPath, ScanTimeout: 1, SpeedTimeout: 1},
		1, candidates, l)
	if len(out) != 0 {
		t.Fatalf("不可达 IP 不应产生结果，got %+v", out)
	}
	if !l.contains("已禁用 WS 检测") {
		t.Fatalf("应告警并禁用 WS 检测, got: %v", l.msgs)
	}
	if _, err := os.Stat(notworkPath); !os.IsNotExist(err) {
		t.Fatalf("非法 WS 路径不得写黑名单 %s（stat err = %v）", notworkPath, err)
	}
}

// TestRunDeepTest_NanMinSpeedFallsBackToDefault 验证 RunDeepTest 对 NaN
// MinSpeed 的兜底：NaN 对任何比较均为 false，speed < NaN 恒假，任何测速成功
// 的 IP 都会通过阈值。兜底为默认值 5 并告警。
func TestRunDeepTest_NanMinSpeedFallsBackToDefault(t *testing.T) {
	l := &testLogger{}
	candidates := []types.FinalResult{{IP: "192.0.2.1", Latency: "1ms", RawLatency: 1}}
	RunDeepTest(context.Background(),
		ScanConfig{SniDomain: "example.com", MinSpeed: math.NaN(), ScanTimeout: 1, SpeedTimeout: 1},
		1, candidates, l)
	if !l.contains("已使用默认值 5") {
		t.Fatalf("NaN MinSpeed 应兜底为默认值 5 并告警, got: %v", l.msgs)
	}
}

// TestCheckWSConnections_CanceledContext 验证 ctx 取消（Ctrl+C/Esc）后
// CheckWSConnections 立即返回包装 context.Canceled 的错误。立即取消时
// 没有任何 IP 被确认检测（results 全为 wsCheckPending），因此不写
// 黑名单——未检测的 IP 不得被误判为"不可用"。
func TestCheckWSConnections_CanceledContext(t *testing.T) {
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok.json")
	resultPath := filepath.Join(dir, "result.json")

	entries := []types.IPAddr{{Address: "127.0.0.1"}, {Address: "127.0.0.2"}}
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("序列化测试条目失败: %v", err)
	}
	if err := os.WriteFile(okPath, data, 0644); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}

	// 回归保护：中断路径不得触发 SaveNotWork（写 cwd 下 notwork.json）。
	// 若实现回退为"忽略 ctx 跑完全部 IP"，该文件会被创建，测试结束后清理
	// （连同 WithFileLockTimeout 产生的锁文件）。
	const notworkPath = "notwork.json"
	_, preErr := os.Stat(notworkPath)
	preExists := preErr == nil
	defer func() {
		if !preExists {
			_ = os.Remove(notworkPath)
			_ = os.Remove(notworkPath + ".lock")
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 立即取消，模拟 Ctrl+C

	c := ScanConfig{WsConnect: "/ws"}
	start := time.Now()
	err = c.CheckWSConnections(ctx, "example.com", okPath, resultPath, &testLogger{})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("已取消的 ctx 应使 CheckWSConnections 返回错误")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("错误应包装 context.Canceled: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("取消后应立即返回，实际耗时 %v", elapsed)
	}
}

// TestFinalizeWSResults_PartialSave 验证三态汇总（中断保留已检测部分）：
// 可用（1）→ 仅日志，不可用（2）→ 黑名单，未检测（0）→ 忽略。
func TestFinalizeWSResults_PartialSave(t *testing.T) {
	ips := []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"}
	results := []int8{wsCheckOK, wsCheckBad, wsCheckPending}

	// 回归保护：SaveNotWork 写 cwd 下 notwork.json，测试后清理（连同锁文件）
	const notworkPath = "notwork.json"
	_, preErr := os.Stat(notworkPath)
	preExists := preErr == nil
	defer func() {
		if !preExists {
			_ = os.Remove(notworkPath)
			_ = os.Remove(notworkPath + ".lock")
		}
	}()

	valid, invalid, unchecked := finalizeWSResults(ips, results, "notwork.json", &testLogger{})
	if valid != 1 || invalid != 1 || unchecked != 1 {
		t.Fatalf("计数 = (%d, %d, %d), want (1, 1, 1)", valid, invalid, unchecked)
	}

	nwData, err := os.ReadFile(notworkPath)
	if err != nil {
		t.Fatalf("读取黑名单失败: %v", err)
	}
	if !strings.Contains(string(nwData), "2.2.2.2") {
		t.Errorf("黑名单应包含不可用 IP 2.2.2.2: %s", nwData)
	}
	if strings.Contains(string(nwData), "1.1.1.1") || strings.Contains(string(nwData), "3.3.3.3") {
		t.Errorf("黑名单不应包含可用/未检测 IP: %s", nwData)
	}
}

// TestFinalizeWSResults_BlacklistDisabled 验证黑名单功能关闭（默认语义）：
// blacklistPath 为空时不可用 IP 不写入任何黑名单文件，且日志提示黑名单未启用。
func TestFinalizeWSResults_BlacklistDisabled(t *testing.T) {
	ips := []string{"1.1.1.1", "2.2.2.2"}
	results := []int8{wsCheckOK, wsCheckBad}

	// 回归保护：关闭时不得创建 cwd 下 notwork.json（连同锁文件）
	const notworkPath = "notwork.json"
	_, preErr := os.Stat(notworkPath)
	preExists := preErr == nil
	defer func() {
		if !preExists {
			_ = os.Remove(notworkPath)
			_ = os.Remove(notworkPath + ".lock")
		}
	}()

	logger := &testLogger{}
	valid, invalid, unchecked := finalizeWSResults(ips, results, "", logger)
	if valid != 1 || invalid != 1 || unchecked != 0 {
		t.Fatalf("计数 = (%d, %d, %d), want (1, 1, 0)", valid, invalid, unchecked)
	}

	// 黑名单文件不应被创建
	if _, err := os.Stat(notworkPath); !os.IsNotExist(err) {
		t.Fatalf("黑名单关闭时不应创建 %s（stat err = %v）", notworkPath, err)
	}

	// 日志应提示黑名单未启用
	if !logger.contains("黑名单未启用") || !logger.contains("2.2.2.2") {
		t.Errorf("日志应提示黑名单未启用及未写入数量, got: %v", logger.msgs)
	}
}
