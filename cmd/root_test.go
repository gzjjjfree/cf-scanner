package cmd

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gzjjjfree/cf-scanner/v2/scanner"
	"github.com/spf13/cobra"
)

// TestRootCmdVersionFlag 冒烟测试 --version 分支：
// 该分支在键盘监听与扫描启动之前返回，可安全在测试进程中执行。
func TestRootCmdVersionFlag(t *testing.T) {
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建管道失败: %v", err)
	}
	os.Stdout = w

	rootCmd.SetArgs([]string{"--version"})
	execErr := rootCmd.Execute()

	w.Close()
	os.Stdout = oldStdout
	out, _ := io.ReadAll(r)

	if execErr != nil {
		t.Fatalf("Execute 失败: %v", execErr)
	}
	if !strings.Contains(string(out), "cf-scanner version") {
		t.Fatalf("--version 输出异常: %q", string(out))
	}

	// 复位本地配置，避免污染同包其他用例
	conf.ShowVer = false
}

// TestRootCmdVersionFlagSkipsCheckWarnings 验证 --version 不触发 Check()
// 的告警输出：即使配置非法（越界输出路径），--version 输出也只含
// 版本号，stdout 与 stderr 均不得出现 "⚠️" 等与版本号无关的清洗告警
// （Check() 告警写 stderr，故两条流都要捕获检查）。
func TestRootCmdVersionFlagSkipsCheckWarnings(t *testing.T) {
	saved := conf
	defer func() { conf = saved }()
	conf.OutPrefix = "../evil" // 会触发 Check() 越界告警的非法配置
	conf.ShowVer = true

	oldStdout, oldStderr := os.Stdout, os.Stderr
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建 stdout 管道失败: %v", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建 stderr 管道失败: %v", err)
	}
	os.Stdout, os.Stderr = stdoutW, stderrW

	rootCmd.SetArgs([]string{"--version"})
	execErr := rootCmd.Execute()

	stdoutW.Close()
	stderrW.Close()
	os.Stdout, os.Stderr = oldStdout, oldStderr
	stdoutOut, _ := io.ReadAll(stdoutR)
	stderrOut, _ := io.ReadAll(stderrR)

	if execErr != nil {
		t.Fatalf("Execute 失败: %v", execErr)
	}
	s := string(stdoutOut)
	if !strings.Contains(s, "cf-scanner version") {
		t.Fatalf("--version 输出异常: %q", s)
	}
	if strings.Contains(s, "⚠️") {
		t.Errorf("--version 不应触发 Check() 告警（stdout）: %q", s)
	}
	if strings.Contains(string(stderrOut), "⚠️") {
		t.Errorf("--version 不应触发 Check() 告警（stderr）: %q", string(stderrOut))
	}
}

// TestRunScanExitsWithoutDeadlock 覆盖 runScan 的非 Esc 退出路径：
// 扫描正常结束（或提前返回）时，runScan 必须先 cancel() 再等待键盘
// 监听协程退出。fake 监听器复刻真实 ListenForStopKey 的通道结构
// （读协程只在 ctx 取消或键盘事件到达时退出，events 永不产生事件），
// 若退出顺序错误（只等 <-keyDone 不 cancel），此测试会超时失败。
func TestRunScanExitsWithoutDeadlock(t *testing.T) {
	dir := t.TempDir()
	ipFile := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(ipFile, nil, 0o644); err != nil {
		t.Fatalf("创建空 IP 文件失败: %v", err)
	}

	orig := listenForStopKey
	listenForStopKey = func(ctx context.Context, cancel context.CancelFunc, done chan struct{}, hint string, stopper *scanner.Stopper) {
		events := make(chan struct{}) // 永不产生事件，模拟无键盘输入/无 Esc
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			select {
			case <-ctx.Done():
			case <-events:
			}
		}()
		defer close(done)
		<-stopped
	}
	defer func() { listenForStopKey = orig }()

	saved := conf
	defer func() { conf = saved }()
	conf.FilePath = ipFile
	conf.IPv6FilePath = ""
	conf.TestNum = 10

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		runScan(ctx, cancel, conf, scanSourcePlan{scanV4: true, v4Path: ipFile})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runScan 未在期限内返回：键盘监听退出路径死锁（cancel 未先于 <-keyDone 调用）")
	}
}

// TestRunWSCheckInterruptedByEsc 覆盖 WS 检测分支的 Esc 中断路径：
// fake 监听器模拟"按 Esc → cancel()"，runWSCheck 必须在期限内返回，
// 输出"WS 检测已中断"，且不得打印"检测完成"或"发生错误"等与真实
// 原因（用户主动中断）不符的结论。同时验证键盘监听协程已完全退出
// （cancel 先于 <-keyDone 的退出顺序，避免终端残留原始模式）。
func TestRunWSCheckInterruptedByEsc(t *testing.T) {
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(okPath, []byte(`[{"address":"127.0.0.1"}]`), 0644); err != nil {
		t.Fatalf("创建测试文件失败: %v", err)
	}

	orig := listenForStopKey
	listenForStopKey = func(ctx context.Context, cancel context.CancelFunc, done chan struct{}, hint string, stopper *scanner.Stopper) {
		defer close(done)
		// 模拟用户按 Esc：置停止标志并取消 ctx（与真实监听器行为一致）
		stopper.Stop()
		cancel()
	}
	defer func() { listenForStopKey = orig }()

	saved := conf
	defer func() { conf = saved }()
	conf.WsConnect = "/ws"
	conf.JsonPath = okPath
	conf.OutPrefix = filepath.Join(dir, "result")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 捕获 stdout 验证输出内容（输出量小，不会阻塞在管道缓冲区）
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建管道失败: %v", err)
	}
	os.Stdout = w

	done := make(chan struct{})
	go func() {
		runWSCheck(ctx, cancel, conf)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		w.Close()
		os.Stdout = oldStdout
		t.Fatal("runWSCheck 未在期限内返回：键盘监听退出路径死锁（cancel 未先于 <-keyDone 调用）")
	}
	w.Close()
	os.Stdout = oldStdout
	out, _ := io.ReadAll(r)
	s := string(out)

	if !strings.Contains(s, "WS 检测已中断") {
		t.Errorf("缺少中断提示，实际输出: %q", s)
	}
	if strings.Contains(s, "检测完成") {
		t.Errorf("误报检测完成: %q", s)
	}
	if strings.Contains(s, "发生错误") {
		t.Errorf("误报检测错误: %q", s)
	}
}

// TestRunScanInterruptedByCtxSignal 覆盖 Ctrl+C（信号取消 ctx）后的输出路径：
// ctx 已取消时 RunScanPool 立即返回空结果，runScan 必须在阶段边界拦截，
// 输出"检测到停止信号，扫描已中断"，而不得打印"没有任何 IP 通过第一阶段
// 测试/未搜到优质 IP"等与真实原因（用户主动中断）不符的诊断结论。
func TestRunScanInterruptedByCtxSignal(t *testing.T) {
	dir := t.TempDir()
	ipFile := filepath.Join(dir, "ips.txt")
	if err := os.WriteFile(ipFile, []byte("1.1.1.1\n"), 0o644); err != nil {
		t.Fatalf("创建 IP 文件失败: %v", err)
	}

	orig := listenForStopKey
	listenForStopKey = func(ctx context.Context, cancel context.CancelFunc, done chan struct{}, hint string, stopper *scanner.Stopper) {
		defer close(done)
		<-ctx.Done()
	}
	defer func() { listenForStopKey = orig }()

	saved := conf
	defer func() { conf = saved }()
	conf.FilePath = ipFile
	conf.IPv6FilePath = ""
	conf.TestNum = 10
	conf.NThreads = 4

	// 模拟已收到 Ctrl+C：进入 runScan 前 ctx 已取消
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// 捕获 stdout 验证输出内容（输出量小，不会阻塞在管道缓冲区）
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建管道失败: %v", err)
	}
	os.Stdout = w

	done := make(chan struct{})
	go func() {
		runScan(ctx, cancel, conf, scanSourcePlan{scanV4: true, v4Path: ipFile})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		w.Close()
		os.Stdout = oldStdout
		t.Fatal("runScan 未在期限内返回")
	}
	w.Close()
	os.Stdout = oldStdout
	out, _ := io.ReadAll(r)
	s := string(out)

	if !strings.Contains(s, "检测到停止信号，扫描已中断") {
		t.Errorf("缺少中断提示，实际输出: %q", s)
	}
	if strings.Contains(s, "没有任何 IP 通过第一阶段") {
		t.Errorf("误报第一阶段失败诊断: %q", s)
	}
	if strings.Contains(s, "未搜到优质 IP") {
		t.Errorf("误报正常结束结论: %q", s)
	}
}

// TestRootCmdFlagDefaults 校验关键 flag 的名称与默认值，
// 防止重命名/默认值漂移（如 latency flag 与 MaxLatency 字段的对应关系）。
// 输出路径类默认值直接引用 scanner 包常量，与 Check()/CheckWSConnections
// 的回退值同源，杜绝多处硬编码漂移。
func TestRootCmdFlagDefaults(t *testing.T) {
	want := map[string]string{
		"file":             "ip.txt",
		"ipv6-file":        "",
		"threads":          "100",
		"test-num":         "500",
		"latency":          "200",
		"speed":            "5",
		"speed-timeout":    "5",
		"scan-timeout":     "2",
		"out-num":          "10",
		"output":           scanner.DefaultOutPrefix,
		"push-json":        scanner.DefaultJsonPath,
		"v5-tag":           "custom-build",
		"ipv6-list-sha256": "",
		"blacklist-path":   "",
	}
	for name, def := range want {
		f := rootCmd.Flags().Lookup(name)
		if f == nil {
			t.Errorf("缺少 flag --%s", name)
			continue
		}
		if f.DefValue != def {
			t.Errorf("--%s 默认值 = %q, want %q", name, f.DefValue, def)
		}
	}
}

// newFlagCmd 构造一个带 -f/--file 与 --ipv6-file flag（默认值与 rootCmd
// 一致）的临时命令并解析给定参数，供 resolveScanSources 测试使用：
// resolveScanSources 依赖 cmd.Flags().Changed("file") 判定 -f 是否显式
// 指定，必须经过真实的 flag 解析才能反映 Changed 状态。
func newFlagCmd(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	c := &cobra.Command{}
	var filePath, ipv6FilePath string
	c.Flags().StringVarP(&filePath, "file", "f", scanner.DefaultFilePath, "")
	c.Flags().StringVar(&ipv6FilePath, "ipv6-file", "", "")
	if err := c.ParseFlags(args); err != nil {
		t.Fatalf("ParseFlags(%v): %v", args, err)
	}
	return c
}

// TestResolveScanSources 覆盖 -f/--ipv6-file 的三种组合场景：
//  1. 两者都指定 → 双来源，各用指定路径；
//  2. 仅指定一个 → 单来源，另一协议不扫描；
//  3. 两者都未指定 → 双来源，回退官方默认路径（ip.txt / ips-v6.txt）。
func TestResolveScanSources(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		conf       scanner.ScanConfig
		wantScanV4 bool
		wantV4Path string
		wantScanV6 bool
		wantV6Path string
	}{
		{
			name:       "两者都指定：合并扫描",
			args:       []string{"-f", "v4.txt", "--ipv6-file", "v6.txt"},
			conf:       scanner.ScanConfig{FilePath: "v4.txt", IPv6FilePath: "v6.txt"},
			wantScanV4: true, wantV4Path: "v4.txt",
			wantScanV6: true, wantV6Path: "v6.txt",
		},
		{
			name:       "仅指定 -f：只扫描 IPv4",
			args:       []string{"-f", "v4.txt"},
			conf:       scanner.ScanConfig{FilePath: "v4.txt"},
			wantScanV4: true, wantV4Path: "v4.txt",
			wantScanV6: false, wantV6Path: "",
		},
		{
			// v4Path 仍从 conf.FilePath 填充（默认 ip.txt），但 scanV4=false
			// 使其不被使用——仅 IPv6 来源生效，默认 ip.txt 不参与扫描
			name:       "仅指定 --ipv6-file：只扫描 IPv6，不扫描默认 ip.txt",
			args:       []string{"--ipv6-file", "v6.txt"},
			conf:       scanner.ScanConfig{FilePath: scanner.DefaultFilePath, IPv6FilePath: "v6.txt"},
			wantScanV4: false, wantV4Path: scanner.DefaultFilePath,
			wantScanV6: true, wantV6Path: "v6.txt",
		},
		{
			name:       "两者都未指定：自动下载官方双列表合并扫描",
			args:       nil,
			conf:       scanner.ScanConfig{FilePath: scanner.DefaultFilePath},
			wantScanV4: true, wantV4Path: scanner.DefaultFilePath,
			wantScanV6: true, wantV6Path: scanner.DefaultIPv6FilePath,
		},
		{
			name:       "显式传 -f 默认值仍算显式指定：只扫描 IPv4",
			args:       []string{"-f", "ip.txt"},
			conf:       scanner.ScanConfig{FilePath: "ip.txt"},
			wantScanV4: true, wantV4Path: "ip.txt",
			wantScanV6: false, wantV6Path: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan := resolveScanSources(newFlagCmd(t, tc.args...), tc.conf)
			if plan.scanV4 != tc.wantScanV4 || plan.v4Path != tc.wantV4Path {
				t.Errorf("IPv4 来源 = (%v, %q), want (%v, %q)", plan.scanV4, plan.v4Path, tc.wantScanV4, tc.wantV4Path)
			}
			if plan.scanV6 != tc.wantScanV6 || plan.v6Path != tc.wantV6Path {
				t.Errorf("IPv6 来源 = (%v, %q), want (%v, %q)", plan.scanV6, plan.v6Path, tc.wantScanV6, tc.wantV6Path)
			}
		})
	}
}
