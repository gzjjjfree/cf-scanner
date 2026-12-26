package scanner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/schollz/progressbar/v3"
)

// ---------------------------------------------------------------------------
// 测试基础设施
// ---------------------------------------------------------------------------

// testTLSCert 是包内 TLS 测试服务器使用的自签证书（与 SSL_CERT_FILE 指向同一证书）。
// 由 TestMain 初始化，早于任何测试运行。
var testTLSCert tls.Certificate

// TestMain 生成自签测试证书并设置 SSL_CERT_FILE。
//
// ScanIP/TestSpeed/checkWSAvailability 内部构造的 tls.Config 均不设置 RootCAs
// （刻意不跳过证书校验），握手时走 x509.SystemCertPool；Linux 上 SystemCertPool
// 优先读取 SSL_CERT_FILE 环境变量，且进程内只加载一次（sync.Once 缓存）。
// 因此必须在任何 TLS 握手发生之前设置该环境变量，否则缓存的是真实系统证书池，
// 测试证书将不被信任。
func TestMain(m *testing.M) {
	certPEM, tlsCert, err := generateTestCertificate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "生成测试证书失败: %v\n", err)
		os.Exit(1)
	}
	f, err := os.CreateTemp("", "cf-scanner-test-ca-*.pem")
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建临时证书文件失败: %v\n", err)
		os.Exit(1)
	}
	if _, err := f.Write(certPEM); err != nil {
		fmt.Fprintf(os.Stderr, "写入临时证书文件失败: %v\n", err)
		os.Exit(1)
	}
	f.Close()

	testTLSCert = tlsCert
	os.Setenv("SSL_CERT_FILE", f.Name())

	code := m.Run()
	os.Remove(f.Name())
	os.Exit(code)
}

// generateTestCertificate 生成覆盖 example.com/localhost/127.0.0.1 的自签证书，
// 返回证书 PEM 与可直接用于 tls.Config 的证书对象。
func generateTestCertificate() (certPEM []byte, tlsCert tls.Certificate, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cf-scanner-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"example.com", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}) // 私钥仅内存使用，不落盘
	return certPEM, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// startTLSOn443 在 127.0.0.1:443 启动 httptest TLS 测试服务器。
//
// ScanIP/TestSpeed/checkWSAvailability 都固定拨号目标 IP 的 443 端口，
// 无法注入自定义端口，因此只能绑定 443；非特权环境绑定失败时跳过用例
// （t.Skip），失败路径用例不依赖该服务器，仍会正常执行。
// 服务器证书由 testTLSCert 提供，客户端经 SSL_CERT_FILE 信任。
func startTLSOn443(t *testing.T, handler http.Handler) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:443")
	if err != nil {
		t.Skipf("无法绑定 127.0.0.1:443（需要特权），跳过该用例: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = ln
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testTLSCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
}

// startTLSOn443v6 在 [::1]:443 启动 httptest TLS 测试服务器（IPv6 回环），
// 用于覆盖 ScanIP/TestSpeed/checkWSAvailability 的 IPv6 拨号链路
// （net.JoinHostPort 对 IPv6 字面量生成 "[::1]:443"）。
// 与 startTLSOn443 相同：非特权环境或 IPv6 不可用时绑定失败即跳过用例。
func startTLSOn443v6(t *testing.T, handler http.Handler) {
	t.Helper()
	ln, err := net.Listen("tcp", "[::1]:443")
	if err != nil {
		t.Skipf("无法绑定 [::1]:443（需要特权或 IPv6 不可用），跳过该用例: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = ln
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testTLSCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
}

// testLogger 是线程安全的 Logger 桩：RunScanPool/RunDeepTest 的多个 worker
// 会并发调用 WriteLog（进度条渲染与结果日志），必须加锁避免 -race 报警。
type testLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (l *testLogger) WriteLog(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, msg)
}

func (l *testLogger) GetTheme() progressbar.Theme { return progressbar.Theme{} }

func (l *testLogger) GetColorCodes() bool { return false }

// contains 判断日志中是否出现过指定子串。
func (l *testLogger) contains(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range l.msgs {
		if strings.Contains(m, substr) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// speedDialTimeout
// ---------------------------------------------------------------------------

func TestSpeedDialTimeout(t *testing.T) {
	tests := []struct {
		name     string
		timeout  time.Duration
		expected time.Duration
	}{
		{"default 5s", 5 * time.Second, 2500 * time.Millisecond},
		{"longer 10s", 10 * time.Second, 5 * time.Second},
		{"floor at 1s", 1 * time.Second, time.Second},
		{"below floor", 100 * time.Millisecond, time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := speedDialTimeout(tt.timeout); got != tt.expected {
				t.Fatalf("speedDialTimeout(%v) = %v, want %v", tt.timeout, got, tt.expected)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// ScanIP
// ---------------------------------------------------------------------------

// TestScanIP_CanceledContext 验证已取消的上下文立即返回失败，不发起拨号。
func TestScanIP_CanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res := ScanIP(ctx, "127.0.0.1", "example.com", time.Second, 10000)
	if res.IsSuccess {
		t.Fatal("已取消的上下文不应探测成功")
	}
	if res.IP != "127.0.0.1" {
		t.Fatalf("IP = %q, want 127.0.0.1", res.IP)
	}
}

// TestScanIP_UnreachableIP 验证不可达 IP 判为失败。
// 127.0.0.1:443 无监听时拨号立即被拒绝；即便本机恰好有服务监听 443，
// 非 TLS 服务或证书不匹配也会使握手失败，两种情况都应判失败。
func TestScanIP_UnreachableIP(t *testing.T) {
	res := ScanIP(context.Background(), "127.0.0.1", "example.com", 2*time.Second, 10000)
	if res.IsSuccess {
		t.Fatal("不可达 IP 不应探测成功")
	}
}

// TestScanIP_HandshakeInterruptedByContext 验证 TLS 握手随 ctx 取消立即返回：
// 服务端接受 TCP 连接但永不完成握手（模拟握手停滞），ctx 取消后 ScanIP
// 必须立即返回失败，而不是占住 worker 直到 timeout deadline。
// 旧实现（SetDeadline + Handshake）会阻塞满 30s，本用例将超时失败。
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestScanIP_HandshakeInterruptedByContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:443")
	if err != nil {
		t.Skipf("无法绑定 127.0.0.1:443（需要特权），跳过该用例: %v", err)
	}
	defer ln.Close()

	// 接受连接但永不完成 TLS 握手，模拟停滞的握手
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // 监听器已关闭
			}
			go func() {
				<-stop
				conn.Close()
			}()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond) // 握手开始后再取消
		cancel()
	}()

	start := time.Now()
	res := ScanIP(ctx, "127.0.0.1", "example.com", 30*time.Second, 10000)
	elapsed := time.Since(start)

	if res.IsSuccess {
		t.Fatal("已取消的握手不应探测成功")
	}
	// HandshakeContext 应在 ctx 取消后立即返回，而非等满 30s timeout
	if elapsed > 5*time.Second {
		t.Fatalf("握手未在 ctx 取消后立即返回，实际耗时 %v（旧实现会等满 deadline）", elapsed)
	}
}

// TestScanIP_TLSHandshakeSuccess 验证 TCP + TLS 握手成功时返回成功结果与延迟。
// 需要绑定 127.0.0.1:443，非特权环境自动跳过。
func TestScanIP_TLSHandshakeSuccess(t *testing.T) {
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	res := ScanIP(context.Background(), "127.0.0.1", "example.com", 5*time.Second, 10000)
	if !res.IsSuccess {
		t.Fatalf("TLS 握手成功应返回 IsSuccess=true: %+v", res)
	}
	if res.IP != "127.0.0.1" {
		t.Fatalf("IP = %q, want 127.0.0.1", res.IP)
	}
	if res.RawLatency < 0 {
		t.Fatalf("RawLatency = %d, 应非负", res.RawLatency)
	}
	if !strings.HasSuffix(res.Latency, "ms") {
		t.Fatalf("Latency = %q, 应以 ms 结尾", res.Latency)
	}
}

// TestScanIP_IPv6Loopback 验证 IPv6 回环地址的扫描链路：
// network 判定为 tcp6 + net.JoinHostPort 生成 "[::1]:443" 拨号成功。
// 需要绑定 [::1]:443，非特权环境自动跳过。
func TestScanIP_IPv6Loopback(t *testing.T) {
	startTLSOn443v6(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	res := ScanIP(context.Background(), "::1", "example.com", 5*time.Second, 10000)
	if !res.IsSuccess {
		t.Fatalf("IPv6 回环 TLS 握手成功应返回 IsSuccess=true: %+v", res)
	}
	if res.IP != "::1" {
		t.Fatalf("IP = %q, want ::1", res.IP)
	}
	if res.RawLatency < 0 {
		t.Fatalf("RawLatency = %d, 应非负", res.RawLatency)
	}
}

// ---------------------------------------------------------------------------
// TestSpeed
// ---------------------------------------------------------------------------

// TestTestSpeed_InvalidDomain 验证非法域名在构造请求前即返回错误。
func TestTestSpeed_InvalidDomain(t *testing.T) {
	_, err := TestSpeed(context.Background(), "127.0.0.1", "http://[::1", time.Second, &testLogger{})
	if err == nil || !strings.Contains(err.Error(), "无效的域名") {
		t.Fatalf("非法域名应返回错误, got %v", err)
	}
}

// TestTestSpeed_UnreachableIP 验证不可达 IP 测速返回错误。
func TestTestSpeed_UnreachableIP(t *testing.T) {
	_, err := TestSpeed(context.Background(), "127.0.0.1", "example.com", 2*time.Second, &testLogger{})
	if err == nil {
		t.Fatal("不可达 IP 测速应返回错误")
	}
}

// TestTestSpeed_DownloadSpeed 验证完整下载路径：收到响应体、计算速度并记录耗时日志。
// 响应体 1MB 低于 10MB 采样阈值，服务端关闭连接（EOF）即结算速度。
func TestTestSpeed_DownloadSpeed(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 1<<20)
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(payload)
	}))

	l := &testLogger{}
	speed, err := TestSpeed(context.Background(), "127.0.0.1", "example.com", 10*time.Second, l)
	if err != nil {
		t.Fatalf("测速不应失败: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("speed = %v, 应大于 0", speed)
	}
	if !l.contains("下载耗费时间") {
		t.Error("应记录下载耗时日志")
	}
}

// TestTestSpeed_IPv6Loopback 验证 IPv6 回环地址的测速链路：
// DialContext 强制 JoinHostPort(ip, "443") 生成 "[::1]:443" 拨号成功。
// 需要绑定 [::1]:443，非特权环境自动跳过。
func TestTestSpeed_IPv6Loopback(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 1<<20)
	startTLSOn443v6(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(payload)
	}))

	l := &testLogger{}
	speed, err := TestSpeed(context.Background(), "::1", "example.com", 10*time.Second, l)
	if err != nil {
		t.Fatalf("IPv6 测速不应失败: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("speed = %v, 应大于 0", speed)
	}
}

// TestTestSpeed_NonOKStatus 验证非 2xx 响应（如 403/404/502 错误页）
// 不计入测速：即使错误页体积很大，也必须返回错误跳过该 IP，
// 避免错误页字节数虚增测速结果。
func TestTestSpeed_NonOKStatus(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 1<<20) // 1MB 错误页，足以超过 MinSpeed 阈值
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write(payload)
	}))

	_, err := TestSpeed(context.Background(), "127.0.0.1", "example.com", 10*time.Second, &testLogger{})
	if err == nil || !strings.Contains(err.Error(), "非 2xx") {
		t.Fatalf("403 错误页应返回非 2xx 错误, got %v", err)
	}
}

// TestTestSpeed_NoBodyData 验证响应头之后没有任何响应体时返回“测速数据不足”。
func TestTestSpeed_NoBodyData(t *testing.T) {
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 不写任何响应体，直接结束请求
	}))

	_, err := TestSpeed(context.Background(), "127.0.0.1", "example.com", 5*time.Second, &testLogger{})
	if err == nil || !strings.Contains(err.Error(), "测速数据不足") {
		t.Fatalf("空响应体应返回“测速数据不足”, got %v", err)
	}
}

// TestTestSpeed_FirstByteWatchdog 验证首字节看门狗：服务端发送响应头后
// 永不写响应体，TestSpeed 应在 firstByteTimeout（2s）内取消测速并返回
// ErrFirstByteTimeout 哨兵错误，同时记录“首字节超时”日志，
// 而不是等满整个测速超时（30s）。
func TestTestSpeed_FirstByteWatchdog(t *testing.T) {
	startTLSOn443(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush() // 立即发送响应头，让客户端进入读取响应体阶段
		}
		<-r.Context().Done() // 永不写响应体，等待客户端取消
	}))

	l := &testLogger{}
	start := time.Now()
	_, err := TestSpeed(context.Background(), "127.0.0.1", "example.com", 30*time.Second, l)
	elapsed := time.Since(start)

	if !errors.Is(err, ErrFirstByteTimeout) {
		t.Fatalf("应返回 ErrFirstByteTimeout, got %v", err)
	}
	if elapsed < time.Second {
		t.Fatalf("看门狗不应在 1s 内触发, 实际耗时 %v", elapsed)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("看门狗应在 ~2s 取消测速, 实际耗时 %v", elapsed)
	}
	if !l.contains("首字节超时") {
		t.Error("应记录首字节超时日志")
	}
}
