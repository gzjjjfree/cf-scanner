package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/gzjjjfree/cf-scanner/internal/types"
)

// ---------------------------------------------------------------------------
// checkWSAvailability：URL 构造与校验防线
// ---------------------------------------------------------------------------

// TestCheckWSAvailability_RejectsInvalidWSPath 表驱动验证 WsConnect 注入防线：
// WsConnect 会被直接拼接进 "wss://"+host+path 的 URL，以下注入变形都必须在
// 拨号之前被拒绝（纯校验路径，不触网）。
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ScanConfig{WsConnect: tt.wsConnect}
			if c.checkWSAvailability(context.Background(), "127.0.0.1", "example.com", &testLogger{}) {
				t.Errorf("非法 WS 路径 %q 应被拒绝", tt.wsConnect)
			}
		})
	}
}

// TestCheckWSAvailability_InvalidHost 表驱动验证非法域名在提取 SNI 主机名
// 失败时直接返回 false（纯校验路径，不触网）。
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
			if c.checkWSAvailability(context.Background(), "127.0.0.1", tt.host, &testLogger{}) {
				t.Errorf("非法域名 %q 应被拒绝", tt.host)
			}
		})
	}
}

// TestCheckWSAvailability_UnreachableIP 验证不可达 IP 的 WS 检测返回 false。
// 127.0.0.1:443 无监听时拨号立即被拒绝；即便本机恰好有服务监听 443，
// 非 WS 服务或证书不匹配也会使握手/升级失败，两种情况都应返回 false。
func TestCheckWSAvailability_UnreachableIP(t *testing.T) {
	c := ScanConfig{WsConnect: "/ws"}
	if c.checkWSAvailability(context.Background(), "127.0.0.1", "example.com", &testLogger{}) {
		t.Fatal("不可达 IP 的 WS 检测应返回 false")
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
	if !c.checkWSAvailability(context.Background(), "127.0.0.1", "example.com", &testLogger{}) {
		t.Fatal("WS 升级成功应返回 true")
	}
}

// TestCheckWSAvailability_ServerRejects 验证服务端返回 403（非 WS 升级响应）
// 时返回 false，且该路径会关闭 resp.Body 释放连接资源。
func TestCheckWSAvailability_ServerRejects(t *testing.T) {
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))

	c := ScanConfig{WsConnect: "/ws"}
	if c.checkWSAvailability(context.Background(), "127.0.0.1", "example.com", &testLogger{}) {
		t.Fatal("服务端拒绝（403）时 WS 检测应返回 false")
	}
}

// ---------------------------------------------------------------------------
// RunScanPool / RunDeepTest 冒烟测试
// ---------------------------------------------------------------------------

// TestRunScanPool_FiltersUnreachableIPs 验证扫描池只保留通过 TCP+TLS 探测的 IP，
// 并按延迟排序。127.0.0.2:443 无监听（拨号被拒）应被过滤。
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestRunScanPool_FiltersUnreachableIPs(t *testing.T) {
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	l := &testLogger{}
	// worker 数/域名/延迟阈值均取自 conf（单一来源，不重复传参）
	results := RunScanPool(context.Background(), ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: 10000}, [][]string{{"127.0.0.1", "127.0.0.2"}}, 2, l)
	if len(results) != 1 || results[0].IP != "127.0.0.1" {
		t.Fatalf("应只保留可达的 127.0.0.1, got %+v", results)
	}
	if !results[0].IsSuccess {
		t.Fatal("保留的结果应为成功项")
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
	RunScanPool(ctx, ScanConfig{NThreads: 2, SniDomain: "example.com", MaxLatency: 100, ScanTimeout: 1}, ips, 3, l)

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

// TestRunSpeedWithWS_CancelsSpeedWhenWSBlocked 验证 WS 检查失败时能立即取消
// 并发启动的测速，而不是等测速超时（避免对被封锁 IP 浪费带宽）。
func TestRunSpeedWithWS_CancelsSpeedWhenWSBlocked(t *testing.T) {
	start := time.Now()
	speedStarted := make(chan struct{})

	speed, err, blocked := runSpeedWithWS(
		context.Background(),
		func() bool { return false },
		func(ctx context.Context) (float64, error) {
			close(speedStarted)
			<-ctx.Done()
			return 0, ctx.Err()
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

	speed, err, blocked := runSpeedWithWS(
		context.Background(),
		func() bool {
			time.Sleep(300 * time.Millisecond)
			wsDoneAt = time.Now()
			close(wsDone)
			return true
		},
		func(ctx context.Context) (float64, error) {
			time.Sleep(100 * time.Millisecond)
			speedDoneAt = time.Now()
			return 12.5, nil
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
	speed, err, blocked := runSpeedWithWS(
		context.Background(),
		nil,
		func(context.Context) (float64, error) { return 8.5, nil },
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
	if !c.checkWSAvailability(context.Background(), "::1", "example.com", &testLogger{}) {
		t.Fatal("IPv6 回环地址 WS 升级成功应返回 true（旧实现 ip+\":443\" 会因冒号过多拨号失败）")
	}
}

// TestCheckWSAvailability_CanceledContext 验证已取消的 ctx 下 WS 检测立即
// 返回 false：拨号 ctx 派生自调用方 ctx，取消后不会等满 wsCheckTimeout。
func TestCheckWSAvailability_CanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := ScanConfig{WsConnect: "/ws"}
	if c.checkWSAvailability(ctx, "127.0.0.1", "example.com", &testLogger{}) {
		t.Fatal("已取消的 ctx 下 WS 检测应返回 false")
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
	// （连同 WithFileLock 产生的锁文件）。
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
