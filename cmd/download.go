package cmd

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"

	"github.com/gzjjjfree/cf-scanner/scanner"
	"github.com/gzjjjfree/cf-scanner/utils"
)

// runDownload 下载 v2ray 定制版 v5-result 可执行文件到可执行文件所在目录。
func runDownload(ctx context.Context, conf scanner.ScanConfig) {
	fmt.Printf("正在下载 v5-result (release tag: %s)\n", conf.V5Tag)
	targetURL, uerr := utils.GetDownloadURL("https://github.com/gzjjjfree/v5-result/releases/download", conf.V5Tag, "v5-result")
	if uerr != nil {
		fmt.Printf("❌ %v\n", uerr)
		return
	}
	fileName := path.Base(targetURL)

	// 1. 获取可执行文件所在的目录
	exePath, err := os.Executable()
	if err != nil {
		fmt.Printf("无法获取可执行文件路径: %v\n", err)
		return
	}
	exeDir := filepath.Dir(exePath) // 获取 /home/.../build/bin 这个目录

	// 2. 拼接完整的目标路径
	fullPath := filepath.Join(exeDir, fileName)
	fmt.Printf("下载目录在: %s\n", exeDir)

	// 3. 完整性校验：优先使用用户通过 --v5-sha256 固定的摘要，
	//    否则向 GitHub API 获取该 release 资产的官方 digest。
	//    fail-closed：两者都不可得时拒绝下载，避免仅靠 HTTPS 传输
	//    而无摘要校验的供应链风险残留。
	expectedSHA256 := conf.V5SHA256
	if expectedSHA256 == "" {
		if digest, derr := utils.FetchGitHubAssetDigest(ctx, "gzjjjfree/v5-result", conf.V5Tag, fileName); derr != nil {
			fmt.Printf("❌ 无法获取官方校验和 (%v)，且未指定 --v5-sha256，拒绝下载\n", derr)
			fmt.Println("请通过 --v5-sha256 <sha256> 显式提供该 release 资产的校验和后重试")
			return
		} else {
			expectedSHA256 = digest
			fmt.Printf("已获取官方 SHA256: %s\n", digest)
		}
	}

	if derr := utils.DownloadVerifiedExecutable(ctx, targetURL, fullPath, expectedSHA256, cliLogger); derr != nil {
		fmt.Printf("下载失败: %v\n", derr)
		return
	}
	fmt.Println(DownloadMsg)
}
