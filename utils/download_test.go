package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// 内容 "hello world" 的 SHA256，用于校验逻辑测试
const helloSHA256 = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

func newTestLogger() Logger {
	return BridgeLogger
}

// 校验和不匹配时必须报错，且不得留下目标文件
func TestDownloadVerifiedExecutableChecksumMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srv.Close()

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

// 校验和匹配时文件正常落盘，非 Windows 平台具有可执行权限
func TestDownloadVerifiedExecutableSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srv.Close()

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

// 未提供校验和时仍可下载（仅记录摘要），兼容普通文件下载场景
func TestDownloadFileNoChecksum(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ip list"))
	}))
	defer srv.Close()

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

// 下载 URL 命名必须与 v5-result release 资产命名一致（darwin 而非 macos）
func TestGetDownloadURLNaming(t *testing.T) {
	got := GetDownloadURL("https://example.com/releases/download", "custom-build", "v5-result")
	if strings.Contains(got, "macos") {
		t.Fatalf("下载 URL 不应使用 macos 命名（真实资产为 darwin）: %s", got)
	}
	if filepath.Base(got) == "" {
		t.Fatalf("下载 URL 缺少文件名: %s", got)
	}
}