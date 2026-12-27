package utils

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gzjjjfree/cf-scanner/v2/internal/logwriter"
	"github.com/gzjjjfree/cf-scanner/v2/internal/types"
	"github.com/schollz/progressbar/v3"
)

// downloadClient 是文件下载共用的 HTTP 客户端：对 DNS/TCP 拨号、TLS 握手、
// 响应头分别设置超时，并带整体超时，避免对端挂起时请求永久卡死。
// CheckRedirect 限制重定向策略（见 checkDownloadRedirect），防止重定向
// 改变最终下载内容或形成重定向环。
//
// 代理策略：显式设置 Proxy: http.ProxyFromEnvironment，读取
// HTTP_PROXY/HTTPS_PROXY/NO_PROXY 环境变量（与 githubAPIClient 的
// http.DefaultTransport 行为一致）；未设置任何代理环境变量时
// ProxyFromEnvironment 返回 nil，请求自动直连。
var downloadClient = &http.Client{
	Timeout:       10 * time.Minute,
	CheckRedirect: checkDownloadRedirect,
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          10,
	},
}

// maxDownloadRedirects 是下载允许的最大重定向次数，防止重定向环。
const maxDownloadRedirects = 5

// downloadAllowedSchemes 是初始下载 URL 允许的协议集合。默认仅 https：
// downloadToFile/DownloadFile/DownloadVerifiedExecutable 是导出 API，
// 直接调用方可传 http:// URL，明文传输内容可被中间人篡改；重定向策略
// （checkDownloadRedirect）只覆盖重定向目标，初始 URL 必须在此单独校验。
// 测试可向该 map 追加 "http" 以使用本地 httptest 服务器。
var downloadAllowedSchemes = map[string]bool{
	"https": true,
}

// downloadRedirectHosts 是下载重定向的目标 host 白名单。
// GitHub release 资产下载会从 github.com 302 到 objects/release-assets.githubusercontent.com；
// Cloudflare IP 列表直连 www.cloudflare.com。未固定 SHA256 的下载（如 ip.txt）
// 若被重定向到任意主机，最终内容即可被改变，故重定向目标必须落在白名单内。
// 测试可向该 map 追加条目。
var downloadRedirectHosts = map[string]bool{
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
	"api.github.com":                       true,
	"www.cloudflare.com":                   true,
}

// checkDownloadRedirect 是 downloadClient 的重定向策略：
// 1) 次数上限防重定向环；2) 目标必须为 https，防止降级到明文传输；
// 3) 目标 host 必须在白名单内，防止重定向改变最终下载内容。
func checkDownloadRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxDownloadRedirects {
		return fmt.Errorf("重定向次数超过上限 %d，拒绝下载", maxDownloadRedirects)
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("重定向目标必须使用 https（当前 %q），拒绝降级下载", req.URL.Scheme)
	}
	host := strings.ToLower(req.URL.Hostname())
	if !downloadRedirectHosts[host] {
		return fmt.Errorf("重定向目标主机 %q 不在下载白名单内，拒绝下载", host)
	}
	return nil
}

// githubAPIClient 用于 GitHub API 调用（获取 release 资产校验和），超时更短。
// 复用下载的重定向策略（https + host 白名单），与 downloadClient 保持一致，
// 防止 API 请求被重定向到任意主机。
// 未设 Transport → 使用 http.DefaultTransport（Proxy: http.ProxyFromEnvironment），
// 代理策略与 downloadClient 一致：读环境变量，未设置时直连。
var githubAPIClient = &http.Client{
	Timeout:       30 * time.Second,
	CheckRedirect: checkDownloadRedirect,
}

// maxDownloadSize 是单个下载文件的响应体大小上限（500MB）。
// v5-result 可执行文件与 ip.txt 都远小于该值；此上限属纵深防御，
// 防止异常/恶意服务端用无限数据填满磁盘。
const maxDownloadSize = 500 << 20

// ErrChecksumMismatch 是 SHA256 校验失败的哨兵错误：downloadToFile 校验
// 不匹配时以 %w 包装返回，调用方用 errors.Is 判定，不依赖错误文案字面量
// （文案修改/本地化不会破坏判定逻辑）。
var ErrChecksumMismatch = errors.New("SHA256 校验失败")

// normalizeSHA256 规范化 SHA-256 摘要：接受 hex 字符串或带 sha256: 前缀的
// 形式，返回小写 hex；空字符串表示不校验。长度或字符非法时返回错误，
// 避免把格式错误的配置变成下载后每次都莫名失败的"摘要不匹配"。
func normalizeSHA256(sum string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(sum))
	trimmed = strings.TrimPrefix(trimmed, "sha256:")
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) != 64 {
		return "", fmt.Errorf("SHA256 必须是 64 位十六进制（可带 sha256: 前缀），当前长度 %d", len(trimmed))
	}
	if _, err := hex.DecodeString(trimmed); err != nil {
		return "", fmt.Errorf("SHA256 不是合法十六进制: %v", err)
	}
	return trimmed, nil
}

// downloadToFile 把 url 的内容下载到 filename：先写入同目录临时文件，
// 下载完成（且可选通过 SHA256 校验）后才重命名覆盖目标，避免留下半截文件。
// expectedSHA256 非空时强制校验，不匹配则丢弃临时文件并返回错误；
// mode 为下载完成后设置的目标文件权限（可执行文件传 0755，Windows 上忽略）。
func downloadToFile(ctx context.Context, downloadURL, filename, expectedSHA256 string, mode os.FileMode, l types.Logger) error {
	want, err := normalizeSHA256(expectedSHA256)
	if err != nil {
		return fmt.Errorf("期望的 SHA256 格式无效: %v", err)
	}

	// 初始 URL 协议校验：仅允许 https（见 downloadAllowedSchemes），
	// 防止导出 API 调用方传入 http:// URL 导致明文下载被中间人篡改。
	parsed, err := url.Parse(downloadURL)
	if err != nil {
		return fmt.Errorf("下载 URL 无效: %v", err)
	}
	if !downloadAllowedSchemes[strings.ToLower(parsed.Scheme)] {
		return fmt.Errorf("下载 URL 必须使用 https（当前 %q），拒绝明文下载", parsed.Scheme)
	}

	// 1. 创建带有 Context 的请求
	req, err := http.NewRequestWithContext(ctx, "GET", downloadURL, nil)
	if err != nil {
		return err
	}

	resp, err := downloadClient.Do(req)
	if err != nil {
		// 如果是因为取消导致的错误，直接返回
		if errors.Is(err, context.Canceled) {
			l.WriteLog("下载已取消")
			return err
		}
		return fmt.Errorf("网络请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("服务器返回状态码异常: %d", resp.StatusCode)
	}

	// 纵深防御：预检 ContentLength 并对响应体设大小上限，
	// 防止异常/恶意服务端用无限数据填满磁盘。
	if resp.ContentLength > maxDownloadSize {
		return fmt.Errorf("响应体大小 %d 超过上限 %d 字节，拒绝下载", resp.ContentLength, maxDownloadSize)
	}
	body := io.LimitReader(resp.Body, maxDownloadSize+1)

	// 2. 先写同目录临时文件，校验通过后再原子替换目标文件
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("创建目录失败: %v", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(filename)+".*.download")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %v", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			tmp.Close()
			os.Remove(tmpName) // 任何失败路径都清理残留的临时文件
		}
	}()

	loggerAdapter := logwriter.New(l)
	l.WriteLog(fmt.Sprintf("📂 目标路径: %s\n", filename))
	bar := progressbar.NewOptions64(
		resp.ContentLength,
		progressbar.OptionSetDescription("下载进度:"),
		progressbar.OptionSetWriter(loggerAdapter),
		progressbar.OptionShowBytes(true),
		progressbar.OptionShowTotalBytes(true),
		progressbar.OptionSetWidth(20),
		progressbar.OptionThrottle(65*time.Millisecond),
		progressbar.OptionShowCount(),
		progressbar.OptionOnCompletion(func() {
			// 与进度条同一输出通道（logger）补换行，避免硬编码 stderr
			// 导致换行与进度条内容分属两个流、终端上错位。
			_, _ = loggerAdapter.Write([]byte("\n"))
		}),
		progressbar.OptionSpinnerType(14),
		//progressbar.OptionFullWidth(),
		progressbar.OptionSetRenderBlankState(true),
	)
	defer bar.Close()

	// io.Copy 默认不可中断，我们需要手动在循环中检查 Context 状态；
	// 同时用 sha256 ewriter 在流式写入的过程中计算文件摘要。
	hasher := sha256.New()
	written, err := copyWithContext(ctx, io.MultiWriter(tmp, bar, hasher), body)
	bar.Finish()

	if err != nil {
		if errors.Is(err, context.Canceled) {
			l.WriteLog("\n下载任务已手动停止\n")
			return err
		}
		return err
	}
	// LimitReader 上限为 maxDownloadSize+1：读到该值说明响应体超过上限，
	// 走下方错误路径时临时文件会被 defer 清理，不会落盘。
	if written > maxDownloadSize {
		return fmt.Errorf("响应体大小超过上限 %d 字节，已丢弃", maxDownloadSize)
	}

	// 3. 完整性校验：期望值非空时强制匹配，否则仅记录实际摘要
	got := hex.EncodeToString(hasher.Sum(nil))
	if want != "" {
		if got != want {
			return fmt.Errorf("%w: 期望 %s, 实际 %s（文件可能被篡改或下载不完整，已丢弃）", ErrChecksumMismatch, want, got)
		}
		l.WriteLog(fmt.Sprintf("✅ SHA256 校验通过: %s\n", got))
	} else {
		l.WriteLog(fmt.Sprintf("⚠️ 未提供校验和，跳过完整性校验 (实际 SHA256: %s)\n", got))
	}

	// 4. 刷盘、设置权限（可执行文件），再原子重命名到目标路径
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("刷新临时文件失败: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(mode); err != nil {
			return fmt.Errorf("设置文件权限失败: %v", err)
		}
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %v", err)
	}
	if err := os.Rename(tmpName, filename); err != nil {
		return fmt.Errorf("替换目标文件失败: %v", err)
	}
	committed = true

	l.WriteLog(fmt.Sprintln("\n下载完成:", filename))
	return nil
}

// DownloadFile 从远端下载文件并保存（不做校验和校验）。
func DownloadFile(ctx context.Context, downloadURL string, filename string, l types.Logger) error {
	return downloadToFile(ctx, downloadURL, filename, "", 0644, l)
}

// DownloadVerifiedExecutable 下载可执行文件并强制校验 SHA256。
// expectedSHA256 为空时直接拒绝（fail-closed），避免仅靠传输层加密
// 而无摘要校验的供应链风险；不匹配则丢弃文件并返回错误。
// 非 Windows 平台下载完成后设置 0755 权限，使其可直接运行。
func DownloadVerifiedExecutable(ctx context.Context, downloadURL, filename, expectedSHA256 string, l types.Logger) error {
	if strings.TrimSpace(expectedSHA256) == "" {
		return fmt.Errorf("未提供 SHA256 校验和，拒绝下载（请使用 --v5-sha256 或确保 GitHub API 可达）")
	}
	return downloadToFile(ctx, downloadURL, filename, expectedSHA256, 0755, l)
}

// FetchGitHubAssetDigest 从 GitHub Releases API 获取指定 release 资产的
// SHA256 摘要（API 返回的 digest 字段由 GitHub 在资产上传时计算）。
// repoSlug 形如 "owner/repo"，tag 为 release tag，assetName 为资产文件名。
func FetchGitHubAssetDigest(ctx context.Context, repoSlug, tag, assetName string) (string, error) {
	// repoSlug 按 / 分段逐段转义：作为导出 API，未来调用方可能传入用户输入，
	// "../" 等成分若不转义会改变 URL 路径结构（tag 已转义，repoSlug 同样处理）。
	// 注意 url.PathEscape 不转义 "." 与 ".."，含这些成分的段会改变 URL 路径
	// 结构（路径注入），必须在入口显式拒绝。
	slugSegments := strings.Split(repoSlug, "/")
	for i, seg := range slugSegments {
		if seg == "." || seg == ".." || strings.Contains(seg, "..") {
			return "", fmt.Errorf("repoSlug 含非法路径成分 %q", seg)
		}
		slugSegments[i] = url.PathEscape(seg)
	}
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/%s", strings.Join(slugSegments, "/"), url.PathEscape(tag))
	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "cf-scanner")

	resp, err := githubAPIClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("请求 GitHub API 失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("GitHub 上不存在 tag %q 的 release 或资产 %q", tag, assetName)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub API 返回状态码异常: %d", resp.StatusCode)
	}

	var release struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&release); err != nil {
		return "", fmt.Errorf("解析 GitHub API 响应失败: %v", err)
	}

	for _, asset := range release.Assets {
		if asset.Name == assetName && asset.Digest != "" {
			return strings.TrimPrefix(asset.Digest, "sha256:"), nil
		}
	}
	return "", fmt.Errorf("release %q 中未找到资产 %q 的校验和", tag, assetName)
}

// 辅助函数：支持 Context 的拷贝
func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	// 每次拷贝 32KB 数据就检查一次是否取消
	buf := make([]byte, 32*1024)
	var written int64
	for {
		select {
		case <-ctx.Done():
			return written, ctx.Err()
		default:
			nr, er := src.Read(buf)
			if nr > 0 {
				nw, ew := dst.Write(buf[0:nr])
				written += int64(nw)
				if ew != nil {
					return written, ew
				}
				// io.Writer 契约要求要么全部写入要么返回错误；
				// 短写且无错误属于契约违反，必须中止，避免计数缺失后继续循环
				if nw != nr {
					return written, io.ErrShortWrite
				}
			}
			if er != nil {
				// 用 errors.Is 判定：EOF 可能被包装，== 比较会漏判
				if errors.Is(er, io.EOF) {
					return written, nil
				}
				return written, er
			}
		}
	}
}

// GetDownloadURL 按当前平台拼接 v5-result release 资产下载地址。
// 不支持的 GOOS/GOARCH 显式报错，避免静默回退到 linux/amd64
// 导致在 freebsd 等平台上下载错误二进制。
func GetDownloadURL(baseURL string, version string, repoName string) (string, error) {
	//baseURL := "https://github.com/gzjjjfree/v5-result/releases/download"
	//https://github.com/gzjjjfree/v5-result/releases/download/custom-build/v5-result-windows-amd64.exe
	var osName, arch, extension string

	// 判定操作系统（资产命名须与 v5-result release 一致：windows/darwin/linux）
	switch runtime.GOOS {
	case "windows":
		osName = "windows"
		extension = ".exe"
	case "darwin": // macOS
		osName = "darwin"
		extension = ""
	case "linux":
		osName = "linux"
		extension = ""
	default:
		return "", fmt.Errorf("不支持的操作系统 %q：v5-result 仅提供 windows/darwin/linux 资产", runtime.GOOS)
	}

	// 判定架构
	switch runtime.GOARCH {
	case "amd64":
		arch = "amd64"
	case "arm64":
		arch = "arm64"
	default:
		return "", fmt.Errorf("不支持的 CPU 架构 %q：v5-result 仅提供 amd64/arm64 资产", runtime.GOARCH)
	}

	// 拼接符合你 Release 命名规则的字符串
	// 假设你的命名是：v5-result-windows-64.zip
	// tag 做 URL 转义，防止 --v5-tag 含 / 等字符时改变 URL 路径结构
	// （与 FetchGitHubAssetDigest 的处理保持一致）
	fileName := fmt.Sprintf("%s-%s-%s%s", repoName, osName, arch, extension)
	return fmt.Sprintf("%s/%s/%s", baseURL, url.PathEscape(version), fileName), nil
}
