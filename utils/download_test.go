package utils

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gzjjjfree/cf-scanner/v2/internal/types"
)

// 内容 "hello world" 的 SHA256，用于校验逻辑测试
const helloSHA256 = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

// newTestLogger 复用 ip_utils_test.go 中的 testLogger（同包测试专用，
// 不向 stdout 输出，避免测试日志噪音）。
func newTestLogger() types.Logger {
	return &testLogger{}
}

// allowTestHTTPScheme 允许测试用本地 httptest 服务器（http://）作为初始
// 下载 URL。downloadAllowedSchemes 默认仅 https，此 helper 仅在测试期间
// 追加 "http"，t.Cleanup 时移除，不影响其他测试与生产默认值。
func allowTestHTTPScheme(t *testing.T) {
	t.Helper()
	downloadAllowedSchemes["http"] = true
	t.Cleanup(func() { delete(downloadAllowedSchemes, "http") })
}

// 校验和不匹配时必须报错，且不得留下目标文件
func TestDownloadVerifiedExecutableChecksumMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srv.Close()
	allowTestHTTPScheme(t)

	dir := t.TempDir()
	target := filepath.Join(dir, "v5-result-test")

	err := DownloadVerifiedExecutable(context.Background(), srv.URL, target, "0000000000000000000000000000000000000000000000000000000000000000", newTestLogger())
	if err == nil {
		t.Fatal("校验和不匹配时应返回错误")
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("校验失败后目标文件应被丢弃，实际 stat err = %v", statErr)
	}
	// 临时文件也不应残留
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("校验失败后目录应无残留文件，实际有 %d 个", len(entries))
	}
}

// 未提供校验和时必须拒绝下载（fail-closed），且不得留下任何文件
func TestDownloadVerifiedExecutableRejectsEmptyChecksum(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	target := filepath.Join(dir, "v5-result-test")

	err := DownloadVerifiedExecutable(context.Background(), srv.URL, target, "", newTestLogger())
	if err == nil {
		t.Fatal("未提供校验和时应拒绝下载")
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("拒绝下载后目标文件不应存在，实际 stat err = %v", statErr)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("拒绝下载后目录应无残留文件，实际有 %d 个", len(entries))
	}
}

// 校验和匹配时文件正常落盘，非 Windows 平台具有可执行权限
func TestDownloadVerifiedExecutableSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srv.Close()
	allowTestHTTPScheme(t)

	dir := t.TempDir()
	target := filepath.Join(dir, "v5-result-test")

	err := DownloadVerifiedExecutable(context.Background(), srv.URL, target, helloSHA256, newTestLogger())
	if err != nil {
		t.Fatalf("校验和匹配时下载应成功: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取目标文件失败: %v", err)
	}
	if string(data) != "hello world" {
		t.Fatalf("文件内容不符: %q", string(data))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatalf("stat 失败: %v", err)
		}
		if info.Mode().Perm() != 0755 {
			t.Fatalf("可执行文件权限应为 0755，实际 %v", info.Mode().Perm())
		}
	}
}

// 支持 sha256: 前缀与大写十六进制
func TestDownloadVerifiedExecutableAcceptsPrefixedUppercaseDigest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srv.Close()
	allowTestHTTPScheme(t)

	dir := t.TempDir()
	target := filepath.Join(dir, "v5-result-test")
	upper := strings.ToUpper(helloSHA256)

	if err := DownloadVerifiedExecutable(context.Background(), srv.URL, target, "sha256:"+upper, newTestLogger()); err != nil {
		t.Fatalf("带 sha256: 前缀和大写的摘要应被接受: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取目标文件失败: %v", err)
	}
	if string(data) != "hello world" {
		t.Fatalf("文件内容不符: %q", string(data))
	}
}

// 未提供校验和时仍可下载（仅记录摘要），兼容普通文件下载场景
func TestDownloadFileNoChecksum(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ip list"))
	}))
	defer srv.Close()
	allowTestHTTPScheme(t)

	dir := t.TempDir()
	target := filepath.Join(dir, "ip.txt")

	if err := DownloadFile(context.Background(), srv.URL, target, newTestLogger()); err != nil {
		t.Fatalf("下载应成功: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读取目标文件失败: %v", err)
	}
	if string(data) != "ip list" {
		t.Fatalf("文件内容不符: %q", string(data))
	}
}

// ---------------------------------------------------------------------------
// copyWithContext
// ---------------------------------------------------------------------------

// shortWriteWriter 违反 io.Writer 契约：返回短写计数但不返回错误。
type shortWriteWriter struct{ n int }

func (w shortWriteWriter) Write(p []byte) (int, error) { return w.n, nil }

// L4 回归：短写且无错误（契约违反）必须返回 io.ErrShortWrite 并中止，
// 不能少计字节后继续循环。
func TestCopyWithContextShortWriteReturnsErrShortWrite(t *testing.T) {
	src := strings.NewReader(strings.Repeat("x", 100))
	n, err := copyWithContext(context.Background(), shortWriteWriter{5}, src)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("err = %v, want io.ErrShortWrite", err)
	}
	if n != 5 {
		t.Fatalf("written = %d, want 5", n)
	}
}

// 正常拷贝：全部字节写入且返回 nil（内容超过 32KB 缓冲区，覆盖多轮循环）。
func TestCopyWithContextCopiesAll(t *testing.T) {
	content := strings.Repeat("y", 70*1024)
	var buf bytes.Buffer
	n, err := copyWithContext(context.Background(), &buf, strings.NewReader(content))
	if err != nil {
		t.Fatalf("copyWithContext: %v", err)
	}
	if n != int64(len(content)) || buf.String() != content {
		t.Fatalf("n/content 不符: n=%d, len=%d", n, len(content))
	}
}

// ctx 已取消：在首次检查处立即返回，不读取任何字节。
func TestCopyWithContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n, err := copyWithContext(ctx, io.Discard, strings.NewReader(strings.Repeat("z", 1024)))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if n != 0 {
		t.Fatalf("written = %d, want 0", n)
	}
}

// 下载 URL 命名必须与 v5-result release 资产命名一致（darwin 而非 macos）
func TestGetDownloadURLNaming(t *testing.T) {
	got, err := GetDownloadURL("https://example.com/releases/download", "custom-build", "v5-result")
	if err != nil {
		t.Fatalf("当前平台应受支持: %v", err)
	}
	if strings.Contains(got, "macos") {
		t.Fatalf("下载 URL 不应使用 macos 命名（真实资产为 darwin）: %s", got)
	}
	if filepath.Base(got) == "" {
		t.Fatalf("下载 URL 缺少文件名: %s", got)
	}
}

// tag 含 / 等特殊字符时必须被 URL 转义，不得改变 URL 路径结构
// （与 FetchGitHubAssetDigest 的 url.PathEscape 处理保持一致）
func TestGetDownloadURLEscapesTag(t *testing.T) {
	got, err := GetDownloadURL("https://example.com/releases/download", "release/1.0 beta", "v5-result")
	if err != nil {
		t.Fatalf("当前平台应受支持: %v", err)
	}
	if !strings.Contains(got, "release%2F1.0%20beta") {
		t.Fatalf("tag 中的 / 与空格应被转义: %s", got)
	}
	// 转义后 tag 与文件名之间只有一个路径分隔符，tag 不引入额外路径段
	rest := strings.TrimPrefix(got, "https://example.com/releases/download/")
	if n := strings.Count(rest, "/"); n != 1 {
		t.Fatalf("URL 结构异常（tag 不应引入额外路径段）: %s", got)
	}
	// 普通 tag 不受影响
	plain, err := GetDownloadURL("https://example.com/releases/download", "custom-build", "v5-result")
	if err != nil {
		t.Fatalf("当前平台应受支持: %v", err)
	}
	if !strings.Contains(plain, "/custom-build/") {
		t.Fatalf("普通 tag 不应被转义: %s", plain)
	}
}

// repoSlug 含 "." / ".." 成分时必须显式拒绝（url.PathEscape 不转义它们，
// 会改变 URL 路径结构）；拒绝发生在发起 HTTP 请求之前，无需网络。
func TestFetchGitHubAssetDigestRejectsDotSegments(t *testing.T) {
	for _, slug := range []string{"..", "owner/..", "../repo", "owner/./repo", "a..b/..c"} {
		if _, err := FetchGitHubAssetDigest(context.Background(), slug, "v1.0", "asset"); err == nil {
			t.Fatalf("repoSlug %q 应被拒绝", slug)
		}
	}
}

// 重定向策略：次数上限、强制 https、host 白名单
func TestCheckDownloadRedirect(t *testing.T) {
	mkReq := func(t *testing.T, rawURL string) *http.Request {
		t.Helper()
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatalf("解析测试 URL 失败: %v", err)
		}
		return &http.Request{URL: u}
	}

	// 白名单内 https 目标放行（via 长度 1 表示第一次重定向）
	if err := checkDownloadRedirect(mkReq(t, "https://objects.githubusercontent.com/x"), []*http.Request{{}}); err != nil {
		t.Fatalf("白名单内 https 重定向应放行: %v", err)
	}
	// 非白名单 host 拒绝
	if err := checkDownloadRedirect(mkReq(t, "https://evil.example.com/x"), []*http.Request{{}}); err == nil {
		t.Fatal("非白名单 host 的重定向应被拒绝")
	}
	// http 降级拒绝（即使 host 在白名单内）
	if err := checkDownloadRedirect(mkReq(t, "http://github.com/x"), []*http.Request{{}}); err == nil {
		t.Fatal("降级到 http 的重定向应被拒绝")
	}
	// 超过次数上限拒绝：via 长度 > maxDownloadRedirects
	via := make([]*http.Request, maxDownloadRedirects+1)
	if err := checkDownloadRedirect(mkReq(t, "https://github.com/x"), via); err == nil {
		t.Fatal("超过重定向次数上限应被拒绝")
	}
	// 恰好上限放行
	viaAtLimit := make([]*http.Request, maxDownloadRedirects)
	if err := checkDownloadRedirect(mkReq(t, "https://github.com/x"), viaAtLimit); err != nil {
		t.Fatalf("重定向次数恰好为上限时应放行: %v", err)
	}
}

// downloadToFile 必须实际执行重定向策略：重定向到非白名单主机时拒绝下载，
// 且不得留下目标文件
func TestDownloadToFileRejectsRedirectToNonAllowlistedHost(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("should not be written"))
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/x", http.StatusFound)
	}))
	defer srv.Close()
	allowTestHTTPScheme(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := DownloadFile(context.Background(), srv.URL, path, newTestLogger()); err == nil {
		t.Fatal("重定向到非白名单主机应失败")
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("重定向被拒后目标文件不应存在，实际 stat err = %v", statErr)
	}
}

// 初始 URL 协议校验：默认仅允许 https，http/其他协议/无协议/非法 URL
// 必须在发起请求前被拒绝（防中间人篡改明文下载）。
func TestDownloadToFileRejectsNonHTTPSScheme(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	cases := []string{
		"http://example.com/ip.txt",
		"ftp://example.com/ip.txt",
		"example.com/ip.txt", // 无协议
		"http://[::1",        // 非法 URL
	}
	for _, raw := range cases {
		if err := DownloadFile(context.Background(), raw, path, newTestLogger()); err == nil {
			t.Fatalf("URL %q 应被拒绝（仅允许 https）", raw)
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("URL %q 被拒后目标文件不应存在", raw)
		}
	}
}
