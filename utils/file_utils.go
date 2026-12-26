package utils

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gzjjjfree/cf-scanner/scanner"
	"github.com/schollz/progressbar/v3"
)

// downloadClient 是文件下载共用的 HTTP 客户端：对 DNS/TCP 拨号、TLS 握手、
// 响应头分别设置超时，并带整体超时，避免对端挂起时请求永久卡死。
var downloadClient = &http.Client{
	Timeout: 10 * time.Minute,
	Transport: &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          10,
	},
}

// githubAPIClient 用于 GitHub API 调用（获取 release 资产校验和），超时更短。
var githubAPIClient = &http.Client{Timeout: 30 * time.Second}

// SaveToCSV 保存详细报告；写盘失败时返回错误，避免静默丢数据。
func SaveToCSV(filename string, data []scanner.FinalResult) error {
	// 1. 提取目录路径并创建 (例如 "result/result.csv")
	dir := filepath.Dir(filename)

	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("创建目录失败: %v", err)
	}

	// 2. 创建文件
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("创建文件失败: %v", err)
	}

	writer := csv.NewWriter(file)
	if err := writer.Write([]string{"IP 地址", "延迟", "下载速度", "时间"}); err != nil {
		file.Close()
		return fmt.Errorf("写入 CSV 失败: %v", err)
	}
	for _, r := range data {
		if err := writer.Write([]string{
			r.IP,
			r.Latency,
			fmt.Sprintf("%.2f", r.DownloadMBs),
			r.CreatedAt.Format("2006-01-02 15:04:05"), // Go 的标准时间格式化写法
		}); err != nil {
			file.Close()
			return fmt.Errorf("写入 CSV 失败: %v", err)
		}
	}

	// csv.Writer 缓冲写入，必须 Flush 并检查 Error 才能确认落盘成功
	writer.Flush()
	if err := writer.Error(); err != nil {
		file.Close()
		return fmt.Errorf("刷新 CSV 失败: %v", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("关闭文件失败: %v", err)
	}
	return nil
}

// saveToJSON 仅保存地址列表
func SaveToJSON(filename string, data []scanner.FinalResult) {
	// 1. 提取目录路径并创建 (例如 "result/result.json")
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Println("创建目录失败:", err)
		return
	}

	// 2. 创建文件
	file, err := os.Create(filename)
	if err != nil {
		log.Println("创建文件失败:", err)
		return
	}
	defer file.Close()

	// 只需要 JSON 里显示 address 字段，
	// FinalResult 的其他字段在定义时均标记为 json:"-"，序列化时会被省略
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "    ")
	if err := encoder.Encode(data); err != nil {
		log.Println("写入 JSON 失败:", err)
	}
}

// appendJSONMu 保证同一进程内 AppendToJSONFile 的读-改-写串行化，
// 避免并发调用时互相覆盖已经读到的内容。
var appendJSONMu sync.Mutex

// AppendToJSONFile 追加保存到指定 JSON 文件（按 address 去重）。
//
// 写入先写同目录临时文件再 os.Rename 覆盖目标，目标文件始终是完整的 JSON
// 数组；写入中途进程崩溃也不会留下半截文件。
func AppendToJSONFile(path string, newResults []scanner.FinalResult) error {
	appendJSONMu.Lock()
	defer appendJSONMu.Unlock()

	var existingData []map[string]interface{}

	// 尝试读取现有文件
	fileData, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("读取现有 JSON 文件失败: %v", err)
	}
	if len(fileData) > 0 {
		// 如果文件存在且不为空，解析现有内容
		if err := json.Unmarshal(fileData, &existingData); err != nil {
			// 如果解析失败，说明原文件可能不是合法的 JSON 数组，记录警告并返回错误
			fmt.Printf("警告: 原文件格式不兼容: %v\n", err)
			return fmt.Errorf("解析现有 JSON 文件失败: %v", err)
		}
	}

	// 用 map 去重，O(n+m)；同时避免新数据内部重复
	seen := make(map[string]struct{}, len(existingData)+len(newResults))
	for _, item := range existingData {
		if address, ok := item["address"].(string); ok {
			seen[address] = struct{}{}
		}
	}

	for _, res := range newResults {
		if _, exists := seen[res.IP]; exists {
			continue
		}
		// 只保留带 json 标签的字段（这里就是 address），
		// 这样可以确保忽略那些标记为 `json:"-"` 的字段
		existingData = append(existingData, map[string]interface{}{
			"address": res.IP,
		})
		seen[res.IP] = struct{}{}
	}

	// 序列化回 JSON 数组（带缩进方便阅读）
	updatedJSON, err := json.MarshalIndent(existingData, "", "    ")
	if err != nil {
		return err
	}

	// 原子写入：临时文件 + rename，不覆盖写入原文件
	return writeFileAtomic(path, updatedJSON)
}

// writeFileAtomic 把 data 原子地写入 path：先写同目录临时文件并刷盘，
// 再重命名覆盖目标，避免写入中途崩溃留下半截文件。
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %v", err)
	}
	tmpName := tmp.Name()
	committed := false
	closed := false
	defer func() {
		if !committed {
			if !closed {
				tmp.Close()
			}
			os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("写入临时文件失败: %v", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("刷新临时文件失败: %v", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %v", err)
	}
	closed = true

	// 保留目标文件权限；CreateTemp 默认 0600
	mode := os.FileMode(0644)
	if info, statErr := os.Stat(path); statErr == nil {
		mode = info.Mode().Perm()
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return fmt.Errorf("设置临时文件权限失败: %v", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("替换 JSON 文件失败: %v", err)
	}
	committed = true

	// 让目录条目落盘（POSIX 支持，失败不影响文件本身的完整性）
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// downloadToFile 把 url 的内容下载到 filename：先写入同目录临时文件，
// 下载完成（且可选通过 SHA256 校验）后才重命名覆盖目标，避免留下半截文件。
// expectedSHA256 非空时强制校验，不匹配则丢弃临时文件并返回错误；
// mode 为下载完成后设置的目标文件权限（可执行文件传 0755，Windows 上忽略）。
func downloadToFile(ctx context.Context, downloadURL, filename, expectedSHA256 string, mode os.FileMode, l Logger) error {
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

	loggerAdapter := writerWrapper{l: l}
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
			fmt.Fprint(os.Stderr, "\n")
		}),
		progressbar.OptionSpinnerType(14),
		//progressbar.OptionFullWidth(),
		progressbar.OptionSetRenderBlankState(true),
	)
	defer bar.Close()

	// io.Copy 默认不可中断，我们需要手动在循环中检查 Context 状态；
	// 同时用 sha256 ewriter 在流式写入的过程中计算文件摘要。
	hasher := sha256.New()
	_, err = copyWithContext(ctx, io.MultiWriter(tmp, bar, hasher), resp.Body)
	bar.Finish()

	if err != nil {
		if errors.Is(err, context.Canceled) {
			l.WriteLog("\n下载任务已手动停止\n")
			return err
		}
		return err
	}

	// 3. 完整性校验：期望值非空时强制匹配，否则仅记录实际摘要
	got := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA256 != "" {
		want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(expectedSHA256), "sha256:"))
		if got != want {
			return fmt.Errorf("SHA256 校验失败: 期望 %s, 实际 %s（文件可能被篡改或下载不完整，已丢弃）", want, got)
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
func DownloadFile(ctx context.Context, downloadURL string, filename string, l Logger) error {
	return downloadToFile(ctx, downloadURL, filename, "", 0644, l)
}

// DownloadVerifiedExecutable 下载可执行文件并校验 SHA256。
// expectedSHA256 非空时强制校验，不匹配则丢弃文件并返回错误；
// 非 Windows 平台下载完成后设置 0755 权限，使其可直接运行。
func DownloadVerifiedExecutable(ctx context.Context, downloadURL, filename, expectedSHA256 string, l Logger) error {
	return downloadToFile(ctx, downloadURL, filename, expectedSHA256, 0755, l)
}

// FetchGitHubAssetDigest 从 GitHub Releases API 获取指定 release 资产的
// SHA256 摘要（API 返回的 digest 字段由 GitHub 在资产上传时计算）。
// repoSlug 形如 "owner/repo"，tag 为 release tag，assetName 为资产文件名。
func FetchGitHubAssetDigest(ctx context.Context, repoSlug, tag, assetName string) (string, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/%s", repoSlug, url.PathEscape(tag))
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
				if nw > 0 {
					written += int64(nw)
				}
				if ew != nil {
					return written, ew
				}
			}
			if er != nil {
				if er == io.EOF {
					return written, nil
				}
				return written, er
			}
		}
	}
}

func GetDownloadURL(baseURL string, version string, repoName string) string {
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
		osName = "linux"
		extension = ""
	}

	// 判定架构
	switch runtime.GOARCH {
	case "amd64":
		arch = "amd64"
	case "arm64":
		arch = "arm64"
	default:
		arch = "amd64"
	}

	// 拼接符合你 Release 命名规则的字符串
	// 假设你的命名是：v5-result-windows-64.zip
	fileName := fmt.Sprintf("%s-%s-%s%s", repoName, osName, arch, extension)
	return fmt.Sprintf("%s/%s/%s", baseURL, version, fileName)
}

var DownloadMsg = `
这是基于 v5-result 分支自动生成的定制版 V2Ray。
已注入 cf-scanner 的 result.json 自动加载逻辑。
请把 result.json 放在 v5-result 同目录的 result 文件夹里
json 格式为：
[
  {
    "address": "104.16.244.51"
  },
  {
    "address": "104.19.46.94"
  }
]
config.json 文件配置的出站 tag 只要头部为 “cdn-” 如 "cdn-proxy"
则生成由 result.json 地址池 IP 组成的出站列表，tag 为 "cdn-proxy-序号"
出站路由写: 
"outbounds": [
  {
    "protocol": "vless",
    "tag": "cdn-vless",
    "settings": {
      "vnext": [
        {
          "address" //可不填, 填了也会被覆盖, 生成除 address 不同, 其他配置相同的出站列表
          "port": 443,
          "users": [
            {
              "id": "UUID",
              "encryption": "none"
            }
          ]
        }
      ]
    },
    "streamSettings": {
      "network": "ws",
      "security": "tls",
      "tlsSettings": {
        "serverName": "cf 代理你的网站名",
        "allowInsecure": false
      },
      "wsSettings": {
        "path": "/",
        "headers": {
          "Host": "cf 代理你的网站名"
        }
      }
    }
  }
]
"routing": {
  "domainStrategy": "AsIs",
  "balancers": [
    {
      "tag": "cdn-balancer",
      "selector": [
        "cdn-"
      ],
      "strategy": {
        "type": "random"
      }
    }
  ],
  "rules": [
    {
      "type": "field",
      "balancerTag": "cdn-balancer",
      "inboundTag": "yourfrom"
    }
  ]
}`
