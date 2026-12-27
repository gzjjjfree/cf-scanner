package utils

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gzjjjfree/cf-scanner/v2/internal/notwork"
	"github.com/gzjjjfree/cf-scanner/v2/internal/types"
)

// testLogger 是 utils 各函数所需的 types.Logger 桩：utils 只依赖
// WriteLog（进度条 UI 配置已拆到 scanner.ProgressUI，utils 不需要）。
type testLogger struct {
	msgs []string
}

func (l *testLogger) WriteLog(msg string) { l.msgs = append(l.msgs, msg) }

func (l *testLogger) contains(substr string) bool {
	for _, msg := range l.msgs {
		if strings.Contains(msg, substr) {
			return true
		}
	}
	return false
}

func TestBuildIPGroupsSkipsInvalidEntriesAndLogsThem(t *testing.T) {
	logger := &testLogger{}
	groups, count, invalid := buildIPGroups(
		[]string{"192.0.2.0/30", "not-a-cidr", "198.51.100.0/30"},
		false,
		3,
		map[string]struct{}{},
		true,
		logger,
	)

	if len(invalid) != 1 || invalid[0] != "not-a-cidr" {
		t.Fatalf("invalid entries = %v, want [not-a-cidr]", invalid)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	if count != 4 {
		t.Fatalf("count = %d, want 4", count)
	}
	if !logger.contains("not-a-cidr") || !logger.contains("已跳过") {
		t.Fatalf("log should report the skipped entry, got: %v", logger.msgs)
	}
}

// 回归保护：带端口的条目（如 "1.2.3.4:8080"）必须在 buildIPGroups 入口被拒绝——
// net.ParseIP 不接受 host:port 形式；若这类条目漏进扫描/检测路径，
// JoinHostPort 会拼出 "[1.2.3.4:8080]:443" 这类非法拨号地址。
func TestBuildIPGroupsRejectsEntriesWithPort(t *testing.T) {
	logger := &testLogger{}
	groups, count, invalid := buildIPGroups(
		[]string{"1.2.3.4:8080", "[2001:db8::1]:443", "192.0.2.0/30"},
		false,
		3,
		map[string]struct{}{},
		true,
		logger,
	)
	if len(invalid) != 2 {
		t.Fatalf("invalid = %v, want the two port-bearing entries", invalid)
	}
	if count != 2 || len(groups) != 1 {
		t.Fatalf("count/groups = %d/%d, want 2/1 (only the valid CIDR survives)", count, len(groups))
	}
	if !logger.contains("1.2.3.4:8080") || !logger.contains("[2001:db8::1]:443") {
		t.Fatalf("log should list both rejected entries, got: %v", logger.msgs)
	}
}

func TestParseIPAllInvalidEntries(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("not-a-cidr\nalso-bad\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger)
	if perr != nil {
		t.Fatalf("条目全部无效属于\"无可用 IP\"而非读取失败，不应返回 error: %v", perr)
	}
	if groups != nil || count != 0 {
		t.Fatalf("groups/count = %v/%d, want nil/0", groups, count)
	}
	if !logger.contains("所有条目格式均无效") {
		t.Fatalf("log should explain that every entry is invalid, got: %v", logger.msgs)
	}
	if !logger.contains("not-a-cidr") || !logger.contains("also-bad") {
		t.Fatalf("log should list every invalid entry, got: %v", logger.msgs)
	}
}

func TestParseIPMixedEntriesSkipsOnlyInvalidOnes(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\nbogus\n198.51.100.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger)
	if len(groups) != 2 || count != 4 {
		t.Fatalf("groups/count = %v/%d, want 2 groups/4 IPs", groups, count)
	}
	if !logger.contains("1 个格式错误条目已跳过") {
		t.Fatalf("log should report skipped entries, got: %v", logger.msgs)
	}
}

func TestParseIPDownloadsToCustomPath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	target := filepath.Join("nested", "custom-ips.txt")
	original := downloadIPListFile
	defer func() { downloadIPListFile = original }()
	downloadIPListFile = func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error {
		if filename != target {
			t.Fatalf("download target = %q, want %q", filename, target)
		}
		if url != IPv4ListURL {
			t.Fatalf("download URL = %q, want %q", url, IPv4ListURL)
		}
		return os.WriteFile(filename, []byte("192.0.2.0/30\n198.51.100.0/30\n"), 0o644)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP(context.Background(), target, 3, "", "notwork.json", logger)
	if count != 4 {
		t.Fatalf("count = %d, want 4", count)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("downloaded file missing at custom path: %v", err)
	}
	if _, err := os.Stat("ip.txt"); !os.IsNotExist(err) {
		t.Fatalf("should not create default ip.txt, err = %v", err)
	}
	if !logger.contains("目标路径: " + target) {
		t.Fatalf("log should report the download target, got: %v", logger.msgs)
	}
}

// 读取失败（文件存在但权限不足）时同样自动下载官方列表覆盖该路径后
// 重新读取，而不是直接中止扫描（与"文件不存在"分支行为一致）。
func TestParseIPRedownloadsWhenFileUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 不支持 POSIX 权限位，无法构造读取失败场景")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	ipFile := "ip.txt"
	if err := os.WriteFile(ipFile, []byte("192.0.2.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.Chmod(ipFile, 0o000); err != nil {
		t.Fatalf("chmod ip.txt: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(ipFile, 0o644) })

	original := downloadIPListFile
	defer func() { downloadIPListFile = original }()
	downloaded := false
	downloadIPListFile = func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error {
		downloaded = true
		if filename != ipFile {
			t.Fatalf("download target = %q, want %q", filename, ipFile)
		}
		if url != IPv4ListURL {
			t.Fatalf("download URL = %q, want %q", url, IPv4ListURL)
		}
		// 真实 downloadToFile 经临时文件 + rename 覆盖目标；测试 stub 先
		// 恢复权限再写入（os.WriteFile 对已存在文件不改权限，0o000 时无法打开）
		if err := os.Chmod(filename, 0o644); err != nil {
			return err
		}
		return os.WriteFile(filename, []byte("198.51.100.0/30\n"), 0o644)
	}

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), ipFile, 3, "", "notwork.json", logger)
	if perr != nil {
		t.Fatalf("读取失败应触发自动下载而非中止: %v", perr)
	}
	if !downloaded {
		t.Fatal("读取失败时未触发自动下载")
	}
	if count != 2 || len(groups) != 1 {
		t.Fatalf("count/groups = %d/%d, want 2/1（下载覆盖后的列表）", count, len(groups))
	}
	if !logger.contains("无法读取该文件") || !logger.contains("正下载官方 IP 列表覆盖后重新读取") {
		t.Fatalf("log should explain the re-download, got: %v", logger.msgs)
	}
}

// F1 回归保护：自动下载且未固定摘要（fail-open 默认）时，必须输出
// "未校验"醒目告警并指明对应的 CLI flag；提供摘要且校验通过时不得告警。
func TestParseIPWarnsOnUnverifiedDownload(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	original := downloadIPListFile
	defer func() { downloadIPListFile = original }()
	downloadIPListFile = func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error {
		return os.WriteFile(filename, []byte("192.0.2.0/30\n"), 0o644)
	}

	logger := &testLogger{}
	if _, _, perr := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger); perr != nil {
		t.Fatalf("ParseIP: %v", perr)
	}
	if !logger.contains("未进行 SHA256 完整性校验") || !logger.contains("--ip-list-sha256") {
		t.Fatalf("unverified v4 download must warn prominently with the flag name, got: %v", logger.msgs)
	}

	logger6 := &testLogger{}
	if _, _, perr := ParseIP6(context.Background(), "ipv6.txt", 3, "", "notwork.json", logger6); perr != nil {
		t.Fatalf("ParseIP6: %v", perr)
	}
	if !logger6.contains("未进行 SHA256 完整性校验") || !logger6.contains("--ipv6-list-sha256") {
		t.Fatalf("unverified v6 download must warn prominently with the flag name, got: %v", logger6.msgs)
	}
}

// serveIPList 把 downloadIPListFile 指向本地测试服务器并返回内容的 SHA256。
// original 须在替换前捕获（即默认实现），用真实 downloadToFile 校验路径。
func serveIPList(t *testing.T, content string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])

	original := downloadIPListFile
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(content))
	}))
	t.Cleanup(srv.Close)
	allowTestHTTPScheme(t)
	downloadIPListFile = func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error {
		return original(ctx, srv.URL, filename, expectedSHA256, l)
	}
	t.Cleanup(func() { downloadIPListFile = original })
	return digest
}

// 固定摘要不匹配时必须拒绝下载，ip.txt 不得被写入。
func TestParseIPRejectsDownloadWithWrongDigest(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}
	content := "192.0.2.0/30\n198.51.100.0/30\n"
	serveIPList(t, content)

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), "ip.txt", 3, strings.Repeat("0", 64), "notwork.json", logger)
	if perr == nil {
		t.Fatal("ParseIP should return an error on checksum mismatch")
	}
	if groups != nil || count != 0 {
		t.Fatalf("groups/count = %v/%d, want nil/0 (checksum mismatch must abort)", groups, count)
	}
	if !logger.contains("SHA256 校验失败") {
		t.Fatalf("log should report checksum mismatch, got: %v", logger.msgs)
	}
	if _, err := os.Stat("ip.txt"); !os.IsNotExist(err) {
		t.Fatalf("ip.txt must not be written on checksum mismatch, err = %v", err)
	}
}

// 摘要匹配时下载正常完成并写入 ip.txt。
func TestParseIPDownloadsWithMatchingDigest(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}
	content := "192.0.2.0/30\n198.51.100.0/30\n"
	digest := serveIPList(t, content)

	logger := &testLogger{}
	groups, count, _ := ParseIP(context.Background(), "ip.txt", 3, digest, "notwork.json", logger)
	if count != 4 || len(groups) != 2 {
		t.Fatalf("count/groups = %d/%d, want 4/2", count, len(groups))
	}
	if !logger.contains("SHA256 校验通过") {
		t.Fatalf("log should report successful verification, got: %v", logger.msgs)
	}
	if logger.contains("未进行 SHA256 完整性校验") {
		t.Fatalf("verified download must not warn about missing checksum, got: %v", logger.msgs)
	}
	data, err := os.ReadFile("ip.txt")
	if err != nil {
		t.Fatalf("read ip.txt: %v", err)
	}
	if string(data) != content {
		t.Fatalf("ip.txt = %q, want %q", string(data), content)
	}
}

// 摘要格式非法时不得发起下载，直接中止并给出明确提示。
func TestParseIPRejectsMalformedDigestWithoutDownloading(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	called := false
	original := downloadIPListFile
	defer func() { downloadIPListFile = original }()
	downloadIPListFile = func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error {
		called = true
		return nil
	}

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), "ip.txt", 3, "not-a-digest", "notwork.json", logger)
	if perr == nil {
		t.Fatal("ParseIP should return an error on malformed digest")
	}
	if groups != nil || count != 0 {
		t.Fatalf("groups/count = %v/%d, want nil/0", groups, count)
	}
	if called {
		t.Fatal("download must not be attempted when the digest format is invalid")
	}
	if !logger.contains("校验和配置无效") {
		t.Fatalf("log should explain the invalid digest, got: %v", logger.msgs)
	}
}

// 黑名单文件损坏时必须中止扫描，绝不能退化为空黑名单继续，
// 否则用户以为过滤生效，实际已标记失效的 IP 全部被放行。
func TestParseIPAbortsOnCorruptedBlacklist(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("{ not json"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger)
	if perr == nil {
		t.Fatal("ParseIP should return an error on corrupted blacklist")
	}
	if groups != nil || count != 0 {
		t.Fatalf("groups/count = %v/%d, want nil/0 (scan must abort on corrupted blacklist)", groups, count)
	}
	if !logger.contains("notwork.json") || !logger.contains("扫描已终止") {
		t.Fatalf("log should explain the abort via logger, got: %v", logger.msgs)
	}
}

// 首次运行没有 notwork.json 属正常情况：不应报错，扫描照常进行。
func TestParseIPProceedsWhenBlacklistFileMissing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger)
	if count != 2 || len(groups) != 1 {
		t.Fatalf("count/groups = %d/%v, want 2/1 group", count, groups)
	}
	for _, msg := range logger.msgs {
		if strings.Contains(msg, "读取黑名单") || strings.Contains(msg, "扫描已终止") {
			t.Fatalf("missing blacklist file should not produce errors, got: %v", logger.msgs)
		}
	}
}

// 回归保护：未过期的黑名单条目必须被过滤掉。
func TestParseIPFiltersBlacklistedIPs(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	data, err := json.Marshal([]notwork.Entry{
		{Address: "192.0.2.1", AddedAt: time.Now()},
	})
	if err != nil {
		t.Fatalf("marshal blacklist: %v", err)
	}
	if err := os.WriteFile("notwork.json", data, 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger)
	if count != 1 {
		t.Fatalf("count = %d, want 1 (blacklisted 192.0.2.1 should be filtered)", count)
	}
	if len(groups) != 1 || len(groups[0]) != 1 || groups[0][0] != "192.0.2.2" {
		t.Fatalf("groups = %v, want [[192.0.2.2]]", groups)
	}
}

// 黑名单功能关闭（默认语义）：blacklistPath 为空时不读取/过滤黑名单，
// 已标记失效的 IP 照常进入扫描结果；抽样日志也不提示"已剔除黑名单"。
func TestParseIPBlacklistDisabledKeepsAllIPs(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	data, err := json.Marshal([]notwork.Entry{
		{Address: "192.0.2.1", AddedAt: time.Now()},
	})
	if err != nil {
		t.Fatalf("marshal blacklist: %v", err)
	}
	if err := os.WriteFile("notwork.json", data, 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), "ip.txt", 3, "", "", logger)
	if perr != nil {
		t.Fatalf("ParseIP should not fail when blacklist disabled: %v", perr)
	}
	if count != 2 || len(groups) != 1 || len(groups[0]) != 2 {
		t.Fatalf("count/groups = %d/%v, want 2/1 group (blacklist must not filter)", count, groups)
	}
	for _, msg := range logger.msgs {
		if strings.Contains(msg, "已剔除黑名单") {
			t.Fatalf("blacklist disabled should not log 已剔除黑名单, got: %v", logger.msgs)
		}
	}
}

// 黑名单功能关闭（默认语义）：即使 cwd 存在损坏的 notwork.json，
// 未指定 --blacklist-path 时不读取该文件，扫描不受影响。
func TestParseIPBlacklistDisabledIgnoresCorruptedFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("{ not json"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), "ip.txt", 3, "", "", logger)
	if perr != nil {
		t.Fatalf("corrupted blacklist must not abort scan when disabled: %v", perr)
	}
	if count != 2 || len(groups) != 1 {
		t.Fatalf("count/groups = %d/%v, want 2/1 group", count, groups)
	}
	for _, msg := range logger.msgs {
		if strings.Contains(msg, "读取黑名单") || strings.Contains(msg, "扫描已终止") {
			t.Fatalf("blacklist disabled should not log blacklist errors, got: %v", logger.msgs)
		}
	}
}

// --blacklist-path 指定自定义路径：过滤生效于该路径而非默认 notwork.json，
// cwd 下的 notwork.json 即使存在也不被读取。
func TestParseIPUsesCustomBlacklistPath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	// 自定义黑名单：拉黑 .1
	custom, err := json.Marshal([]notwork.Entry{
		{Address: "192.0.2.1", AddedAt: time.Now()},
	})
	if err != nil {
		t.Fatalf("marshal custom blacklist: %v", err)
	}
	if err := os.WriteFile("custom-bl.json", custom, 0o644); err != nil {
		t.Fatalf("write custom-bl.json: %v", err)
	}
	// cwd 下的默认文件名黑名单：拉黑 .2——未指定该路径时不得生效
	defaultBL, err := json.Marshal([]notwork.Entry{
		{Address: "192.0.2.2", AddedAt: time.Now()},
	})
	if err != nil {
		t.Fatalf("marshal default blacklist: %v", err)
	}
	if err := os.WriteFile("notwork.json", defaultBL, 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), "ip.txt", 3, "", "custom-bl.json", logger)
	if perr != nil {
		t.Fatalf("ParseIP failed: %v", perr)
	}
	// /30 剔除网络/广播地址后可用地址为 .1/.2：自定义黑名单拉黑 .1 后
	// 仅剩 .2；notwork.json 拉黑的 .2 不参与过滤（未指定该路径）
	if count != 1 || len(groups) != 1 || len(groups[0]) != 1 || groups[0][0] != "192.0.2.2" {
		t.Fatalf("count/groups = %d/%v, want 1/[[192.0.2.2]] (custom path only)", count, groups)
	}
}

// parseIPSpan 对小区间的解析必须与旧 ParseCIDR 语义一致：
// 地址数 > 2 的网段剔除网络地址与广播地址，/31、/32 与单个 IP 原样返回。
func TestParseIPSpanSmallBlocks(t *testing.T) {
	cases := []struct {
		cidr        string
		count       uint64
		first, last string
	}{
		{"192.0.2.0/30", 2, "192.0.2.1", "192.0.2.2"},
		{"192.0.2.0/31", 2, "192.0.2.0", "192.0.2.1"},
		{"192.0.2.5/32", 1, "192.0.2.5", "192.0.2.5"},
		{"192.0.2.7", 1, "192.0.2.7", "192.0.2.7"},
	}
	for _, tc := range cases {
		span, err := parseIPSpan(tc.cidr)
		if err != nil {
			t.Fatalf("parseIPSpan(%q): %v", tc.cidr, err)
		}
		if span.count.Cmp(new(big.Int).SetUint64(tc.count)) != 0 || span.first.String() != tc.first || span.last.String() != tc.last {
			t.Errorf("parseIPSpan(%q) = count %d [%s..%s], want count %d [%s..%s]",
				tc.cidr, span.count, span.first, span.last, tc.count, tc.first, tc.last)
		}
	}

	if _, err := parseIPSpan("not-a-cidr"); err == nil {
		t.Error("parseIPSpan(not-a-cidr) should return an error")
	}
}

// /8 大段的区间计算必须 O(1) 且正确：2^24 个地址，剔除网络与广播地址。
func TestParseIPSpanLargeCIDR(t *testing.T) {
	span, err := parseIPSpan("10.0.0.0/8")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	if want := big.NewInt(int64(1<<24 - 2)); span.count.Cmp(want) != 0 {
		t.Fatalf("count = %d, want %d", span.count, want)
	}
	if span.first.String() != "10.0.0.1" || span.last.String() != "10.255.255.254" {
		t.Fatalf("span = [%s..%s], want [10.0.0.1..10.255.255.254]", span.first, span.last)
	}
}

// IPv6 小区间与超大段（/32，地址数 2^96 远超 uint64）都必须正确处理：
// 计数精确不封顶、区间端点正确、抽样覆盖整个网段而非开头一小段。
func TestParseIPSpanIPv6(t *testing.T) {
	span, err := parseIPSpan("2001:db8::/126")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	if span.count.Cmp(big.NewInt(2)) != 0 || span.first.String() != "2001:db8::1" || span.last.String() != "2001:db8::2" {
		t.Fatalf("span = count %d [%s..%s], want count 2 [2001:db8::1..2001:db8::2]",
			span.count, span.first, span.last)
	}

	// 2001:db8::/32 有 2^96 个地址，剔除网络/广播后可用区间 = 2^96 - 2。
	// 计数必须精确（不得封顶为 MaxUint64），last 必须是网段末尾地址。
	span, err = parseIPSpan("2001:db8::/32")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	wantCount := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 96), big.NewInt(2))
	if span.count.Cmp(wantCount) != 0 {
		t.Fatalf("count = %s, want exact %s (must not be capped)", span.count, wantCount)
	}
	if span.first.String() != "2001:db8::1" {
		t.Fatalf("first = %s, want 2001:db8::1", span.first)
	}
	// /32 剩 96 位主机位：广播地址 = 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff，
	// 剔除后可用 last = ...fffe
	if span.last.String() != "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe" {
		t.Fatalf("last = %s, want 2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", span.last)
	}
}

// 回归保护：/32 超大 IPv6 网段（地址数 2^96 >> uint64）的抽样必须覆盖
// 整个网段，而不是集中在开头约一个 /64（uint64 偏移封顶的历史 bug）。
// 抽样按步长桶顺序推进，最后一个桶的偏移必然落在网段后段——
// 若实现退回 uint64 偏移，所有样本都会挤在开头 2^64 范围内。
func TestSampleRangeHugeIPv6CoversWholeBlock(t *testing.T) {
	span, err := parseIPSpan("2001:db8::/32")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	const target = 500
	got := sampleRange(span, target, map[string]struct{}{})
	if len(got) < target || len(got) > target+1 {
		t.Fatalf("sampleRange len = %d, want %d..%d", len(got), target, target+1)
	}

	first := new(big.Int).SetBytes(span.first.To16())
	// 步长桶顺序推进：第 i 个样本的偏移 ∈ [i*step, (i+1)*step)，
	// 因此最后一个样本的偏移必然 ≥ (target-1)*step ≈ count*(target-1)/target，
	// 远超一个 /64（2^64）——样本不可能全部集中在开头一个 /64 内。
	maxOffset := new(big.Int)
	for _, ip := range got {
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() != nil {
			t.Fatalf("sampled %q is not a valid IPv6 address", ip)
		}
		if !strings.HasPrefix(ip, "2001:db8:") {
			t.Fatalf("sampled %q outside 2001:db8::/32", ip)
		}
		v := new(big.Int).SetBytes(parsed.To16())
		off := new(big.Int).Sub(v, first)
		if off.Sign() < 0 || off.Cmp(span.count) >= 0 {
			t.Fatalf("sampled %q offset %s outside span [0, %s)", ip, off, span.count)
		}
		if off.Cmp(maxOffset) > 0 {
			maxOffset.Set(off)
		}
	}
	// 最后一个样本的偏移必须深入网段后段（至少超过网段一半），
	// 证明抽样覆盖整个 /32 而非开头一个 /64。
	half := new(big.Int).Rsh(span.count, 1)
	if maxOffset.Cmp(half) <= 0 {
		t.Fatalf("max sampled offset %s <= half of span %s: sampling concentrated at block start", maxOffset, half)
	}
}

// 回归保护：/8 大段必须在数值区间上抽样而不是全量展开
// （旧实现会物化 1600 万个 IP 字符串，数百 MB 内存 + 长时间 GC 停顿）。
func TestBuildIPGroupsLargeCIDRSamplesWithoutExpanding(t *testing.T) {
	logger := &testLogger{}
	groups, count, invalid := buildIPGroups(
		[]string{"10.0.0.0/8"},
		false,
		500,
		map[string]struct{}{},
		true,
		logger,
	)
	if len(invalid) != 0 {
		t.Fatalf("invalid = %v, want none", invalid)
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want 1", len(groups))
	}
	// 步长 = (2^24-2)/500 = 33554，桶数 = ceil((2^24-2)/33554) = 501
	if count < 500 || count > 501 {
		t.Fatalf("count = %d, want 500..501 (sampled, not expanded)", count)
	}
	if count != len(groups[0]) {
		t.Fatalf("count = %d, want len(groups[0]) = %d", count, len(groups[0]))
	}
	seen := make(map[string]struct{}, len(groups[0]))
	for _, ip := range groups[0] {
		v4 := net.ParseIP(ip).To4()
		if v4 == nil || v4[0] != 10 {
			t.Fatalf("sampled IP %q outside 10.0.0.0/8", ip)
		}
		if _, dup := seen[ip]; dup {
			t.Fatalf("duplicate sampled IP %q", ip)
		}
		seen[ip] = struct{}{}
	}
}

// L8 回归：testCount <= 0（直接调用兼容分支）不得全量物化大段——
// /8 按默认抽样数（500）抽样而非展开上千万个 IP（OOM），并记录回退告警。
func TestBuildIPGroupsNonPositiveTestCountSamplesLargeSpan(t *testing.T) {
	logger := &testLogger{}
	groups, count, invalid := buildIPGroups(
		[]string{"10.0.0.0/8"},
		false,
		0,
		map[string]struct{}{},
		true,
		logger,
	)
	if len(invalid) != 0 {
		t.Fatalf("invalid = %v, want none", invalid)
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want 1", len(groups))
	}
	// 步长 = (2^24-2)/500 = 33554，桶数 = 501
	if count < 500 || count > 501 {
		t.Fatalf("count = %d, want 500..501 (sampled with default count, not expanded)", count)
	}
	if !logger.contains("默认值") {
		t.Fatalf("log should report the fallback to default sample count, got: %v", logger.msgs)
	}
}

// testCount <= 0 时小区间（数量不超过默认抽样数）仍全量展开，语义不变。
func TestBuildIPGroupsNonPositiveTestCountExpandsSmallSpan(t *testing.T) {
	logger := &testLogger{}
	groups, count, _ := buildIPGroups(
		[]string{"192.0.2.0/30"},
		false,
		-1,
		map[string]struct{}{},
		true,
		logger,
	)
	if count != 2 || len(groups) != 1 || groups[0][0] != "192.0.2.1" || groups[0][1] != "192.0.2.2" {
		t.Fatalf("groups/count = %v/%d, want [[192.0.2.1 192.0.2.2]]/2", groups, count)
	}
}

// 大段抽样路径的黑名单过滤（确定性场景）：/29 可用地址 .1~.6，
// 黑名单占前 5 个，target=6 → 步长=1，每桶仅一个偏移量，
// 前 5 桶全部命中黑名单被放弃，只能抽到 .6。
func TestSampleRangeRespectsBlacklistDeterministic(t *testing.T) {
	span, err := parseIPSpan("192.0.2.0/29")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	blacklist := map[string]struct{}{
		"192.0.2.1": {},
		"192.0.2.2": {},
		"192.0.2.3": {},
		"192.0.2.4": {},
		"192.0.2.5": {},
	}
	got := sampleRange(span, 6, blacklist)
	if len(got) != 1 || got[0] != "192.0.2.6" {
		t.Fatalf("sampleRange = %v, want [192.0.2.6]", got)
	}
}

// 大段抽样路径的黑名单过滤（随机桶场景）：黑名单地址绝不能出现，
// 结果必须唯一且落在网段内。/24 可用 254 个地址，步长=2，桶数=127；
// 每桶最多重试 5 次，整桶丢失概率极低，允许少量损失。
func TestSampleRangeRespectsBlacklistRandomBuckets(t *testing.T) {
	span, err := parseIPSpan("192.0.2.0/24")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	blacklist := map[string]struct{}{
		"192.0.2.10":  {},
		"192.0.2.200": {},
	}
	got := sampleRange(span, 100, blacklist)
	if len(got) < 120 || len(got) > 127 {
		t.Fatalf("sampleRange len = %d, want 120..127", len(got))
	}
	seen := make(map[string]struct{}, len(got))
	for _, ip := range got {
		if _, blocked := blacklist[ip]; blocked {
			t.Fatalf("blacklisted IP %q must not appear in samples", ip)
		}
		v4 := net.ParseIP(ip).To4()
		if v4 == nil || v4[0] != 192 || v4[1] != 0 || v4[2] != 2 {
			t.Fatalf("sampled IP %q outside 192.0.2.0/24", ip)
		}
		if _, dup := seen[ip]; dup {
			t.Fatalf("duplicate sampled IP %q", ip)
		}
		seen[ip] = struct{}{}
	}
}

// ParseCIDR 保留旧行为（展开后剔除网络与广播地址），供既有调用方兼容使用。
func TestParseCIDRWrapper(t *testing.T) {
	got, err := ParseCIDR("192.0.2.0/30")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}
	if len(got) != 2 || got[0] != "192.0.2.1" || got[1] != "192.0.2.2" {
		t.Fatalf("ParseCIDR = %v, want [192.0.2.1 192.0.2.2]", got)
	}

	got, err = ParseCIDR("192.0.2.9")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}
	if len(got) != 1 || got[0] != "192.0.2.9" {
		t.Fatalf("ParseCIDR = %v, want [192.0.2.9]", got)
	}

	if _, err = ParseCIDR("bogus"); err == nil {
		t.Fatal("ParseCIDR(bogus) should return an error")
	}
}

// L1 回归保护：ParseCIDR 对超过物化上限的大段必须报错而非全量展开
// （/8 会物化 1600 万个 IP 字符串，OOM 陷阱）；上限内的小段照常展开。
func TestParseCIDRRejectsLargeBlock(t *testing.T) {
	if _, err := ParseCIDR("10.0.0.0/8"); err == nil {
		t.Fatal("ParseCIDR(/8) should return an error (exceeds expansion cap)")
	}
	// /16 可用地址 65534 ≤ 上限 65536：仍允许展开
	if _, err := ParseCIDR("10.0.0.0/16"); err != nil {
		t.Fatalf("ParseCIDR(/16) should succeed within cap: %v", err)
	}
}

// L2 回归保护：buildIPGroups 对超大 testCount（直接调用方绕过 Check() 传入）
// 必须钳制到上限抽样而非以过大 target 物化大段，并记录告警。
func TestBuildIPGroupsClampsExcessiveTestCount(t *testing.T) {
	logger := &testLogger{}
	groups, count, invalid := buildIPGroups(
		[]string{"10.0.0.0/8"},
		false,
		100000, // 远超 Check() 上限 5000 的直接调用方输入
		map[string]struct{}{},
		true,
		logger,
	)
	if len(invalid) != 0 {
		t.Fatalf("invalid = %v, want none", invalid)
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want 1", len(groups))
	}
	// 钳制到 5000 后按步长桶抽样：5000..5001 个
	if count < 5000 || count > 5001 {
		t.Fatalf("count = %d, want 5000..5001 (clamped to maxSampleTarget)", count)
	}
	if !logger.contains("钳制") {
		t.Fatalf("log should report the clamp, got: %v", logger.msgs)
	}
}

// 端到端回归：ip.txt 含 /8 大段时不得全量展开，抽样结果必须正确。
func TestParseIPLargeCIDREndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("10.0.0.0/8\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP(context.Background(), "ip.txt", 500, "", "notwork.json", logger)
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want 1", len(groups))
	}
	if count < 500 || count > 501 || count != len(groups[0]) {
		t.Fatalf("count = %d, want 500..501", count)
	}
	for _, ip := range groups[0] {
		v4 := net.ParseIP(ip).To4()
		if v4 == nil || v4[0] != 10 {
			t.Fatalf("IP %q outside 10.0.0.0/8", ip)
		}
	}
	if !logger.contains("随机抽样数") {
		t.Fatalf("log should report the sample count, got: %v", logger.msgs)
	}
}

// 合法 JSON 数组输入：逐条提取 address，isJSONInput 必须为 true。
func TestReadLinesValidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ips.json")
	content := `[{"address":"192.0.2.0/30"},{"address":"198.51.100.0/30"}]`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write ips.json: %v", err)
	}

	ips, isJSON, err := ReadLines(path)
	if err != nil {
		t.Fatalf("ReadLines: %v", err)
	}
	if !isJSON {
		t.Fatalf("isJSONInput = false, want true")
	}
	if len(ips) != 2 || ips[0] != "192.0.2.0/30" || ips[1] != "198.51.100.0/30" {
		t.Fatalf("ips = %v, want [192.0.2.0/30 198.51.100.0/30]", ips)
	}
}

// 普通文本输入：逐行读取，isJSONInput 必须为 false。
func TestReadLinesPlainText(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ips.txt")
	if err := os.WriteFile(path, []byte("192.0.2.0/30\n# comment\n198.51.100.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ips.txt: %v", err)
	}

	ips, isJSON, err := ReadLines(path)
	if err != nil {
		t.Fatalf("ReadLines: %v", err)
	}
	if isJSON {
		t.Fatalf("isJSONInput = true, want false")
	}
	if len(ips) != 2 || ips[0] != "192.0.2.0/30" || ips[1] != "198.51.100.0/30" {
		t.Fatalf("ips = %v, want [192.0.2.0/30 198.51.100.0/30]", ips)
	}
}

// 回归保护：IP 输入文件没有大小边界时，极大的输入文件会带来多份全量内存
// 占用（原始字节 + 字符串转换 + 行切片）。ReadLines 必须拒绝超过 1 MB 的
// 文件并给出明确提示；恰好 1 MB 的文件仍应正常读取。
func TestReadLinesRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()

	// 超限文件（1 MB + 1 字节）：必须拒绝
	bigPath := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(bigPath, append(bytes.Repeat([]byte("1.2.3.4\n"), 131072), 'x'), 0o644); err != nil {
		t.Fatalf("写入超限文件失败: %v", err)
	}
	ips, isJSON, err := ReadLines(bigPath)
	if err == nil {
		t.Fatal("ReadLines 应拒绝超过 1 MB 的文件")
	}
	if ips != nil || isJSON {
		t.Fatalf("ReadLines = %v/%v, want nil/false on size error", ips, isJSON)
	}
	if !strings.Contains(err.Error(), "1 MB") {
		t.Fatalf("错误应提示大小上限，got: %v", err)
	}

	// 恰好 1 MB 的文件（131072 行 × 8 字节）：不得误伤
	exactPath := filepath.Join(dir, "exact.txt")
	if err := os.WriteFile(exactPath, bytes.Repeat([]byte("1.2.3.4\n"), 131072), 0o644); err != nil {
		t.Fatalf("写入恰好 1 MB 的文件失败: %v", err)
	}
	ips, _, err = ReadLines(exactPath)
	if err != nil {
		t.Fatalf("恰好 1 MB 的文件不应被拒绝: %v", err)
	}
	if len(ips) != 131072 {
		t.Fatalf("恰好 1 MB 的文件应解析出 131072 个条目, got %d", len(ips))
	}
}

// 回归保护（B12）：以 [ 开头但 JSON 反序列化失败时，必须返回明确错误，
// 绝不能静默降级为逐行文本解析（否则每行 JSON 都被当作"IP"，全部格式错误）。
func TestReadLinesJSONPrefixButInvalidReturnsError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	// 以 [ 开头但不是合法 JSON 数组
	if err := os.WriteFile(path, []byte("[{\"address\": \"192.0.2.0/30\"}\n"), 0o644); err != nil {
		t.Fatalf("write bad.json: %v", err)
	}

	ips, isJSON, err := ReadLines(path)
	if err == nil {
		t.Fatalf("ReadLines err = nil, want a clear JSON parse error")
	}
	if ips != nil || isJSON {
		t.Fatalf("ReadLines = %v/%v, want nil/false on parse error", ips, isJSON)
	}
	if !strings.Contains(err.Error(), "JSON") {
		t.Fatalf("error should mention JSON format, got: %v", err)
	}
}

// 端到端回归（B12）：JSON 前缀但解析失败的 IP 文件，按"读取失败"处理——
// 自动下载官方列表覆盖该路径后重新读取；下载覆盖后的文件为合法 JSON 时
// 扫描正常继续，绝不退化为文本解析产生大量"格式无效"报错。
func TestParseIPAbortsOnMalformedJSONFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("[{\"address\": \"192.0.2.0/30\"}\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	original := downloadIPListFile
	defer func() { downloadIPListFile = original }()
	downloadIPListFile = func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error {
		if filename != "ip.txt" {
			t.Fatalf("download target = %q, want ip.txt", filename)
		}
		// 覆盖为合法 JSON 列表，模拟官方列表下载成功
		return os.WriteFile(filename, []byte("[{\"address\": \"198.51.100.1\"}]"), 0o644)
	}

	logger := &testLogger{}
	groups, count, perr := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger)
	if perr != nil {
		t.Fatalf("读取失败应触发自动下载覆盖而非中止: %v", perr)
	}
	if count != 1 || len(groups) != 1 {
		t.Fatalf("count/groups = %d/%d, want 1/1（下载覆盖后的合法列表）", count, len(groups))
	}
	if logger.contains("格式无效") {
		t.Fatalf("log must not fall back to per-line text parsing, got: %v", logger.msgs)
	}
}

// ---------------------------------------------------------------------------
// IPv6 支持
// ---------------------------------------------------------------------------

// IPv6 网段解析：buildIPGroups 必须产出规范化的 IPv6 字符串，
// 与 IPv4 条目互不干扰；非法条目仍被记录并跳过。
func TestBuildIPGroupsIPv6(t *testing.T) {
	logger := &testLogger{}
	groups, count, invalid := buildIPGroups(
		[]string{"2001:db8::/126", "192.0.2.0/30", "bogus::gg"},
		false,
		10,
		map[string]struct{}{},
		true,
		logger,
	)
	if len(invalid) != 1 || invalid[0] != "bogus::gg" {
		t.Fatalf("invalid = %v, want [bogus::gg]", invalid)
	}
	if count != 4 {
		t.Fatalf("count = %d, want 4 (2 v6 + 2 v4 可用地址)", count)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	// 2001:db8::/126 剔除网络与广播地址后剩 .1 与 .2
	if groups[0][0] != "2001:db8::1" || groups[0][1] != "2001:db8::2" {
		t.Fatalf("v6 group = %v, want [2001:db8::1 2001:db8::2]", groups[0])
	}
}

// 单个 IPv6 地址条目（无 CIDR 后缀）必须原样返回自身。
func TestParseIPSpanIPv6SingleAddress(t *testing.T) {
	span, err := parseIPSpan("2001:db8::1")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	if span.count.Cmp(big.NewInt(1)) != 0 || span.first.String() != "2001:db8::1" || span.last.String() != "2001:db8::1" {
		t.Fatalf("span = count %d [%s..%s], want count 1 [2001:db8::1..2001:db8::1]",
			span.count, span.first, span.last)
	}
}

// 端到端：ip.txt 混合 IPv4/IPv6 条目，全部正确解析并抽样。
func TestParseIPMixedV4V6EndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\n2001:db8::/126\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger)
	if count != 4 || len(groups) != 2 {
		t.Fatalf("count/groups = %d/%d, want 4/2", count, len(groups))
	}
	for _, g := range groups {
		for _, ip := range g {
			if net.ParseIP(ip) == nil {
				t.Fatalf("IP %q 不是合法地址", ip)
			}
		}
	}
}

// 黑名单规范化回归：notwork.json 中非规范文本形式（大写/前导零）的
// IPv6 条目必须能过滤掉规范形式的抽样结果——否则同一地址因文本形式
// 不同而重复记录、且过滤漏判。
func TestParseIPFiltersBlacklistedIPv6Normalized(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("2001:db8::/126\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	// 非规范形式：2001:0DB8::1 与抽样的 2001:db8::1 是同一地址
	data, err := json.Marshal([]notwork.Entry{
		{Address: "2001:0DB8::1", AddedAt: time.Now()},
	})
	if err != nil {
		t.Fatalf("marshal blacklist: %v", err)
	}
	if err := os.WriteFile("notwork.json", data, 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP(context.Background(), "ip.txt", 3, "", "notwork.json", logger)
	if count != 1 {
		t.Fatalf("count = %d, want 1 (黑名单 2001:0DB8::1 应过滤 2001:db8::1)", count)
	}
	if len(groups) != 1 || len(groups[0]) != 1 || groups[0][0] != "2001:db8::2" {
		t.Fatalf("groups = %v, want [[2001:db8::2]]", groups)
	}
}

// --ipv6-file 缺失时必须自动下载 Cloudflare ips-v6 列表（而非 ips-v4）
// 到指定路径，抽样结果为规范 IPv6 地址。
func TestParseIP6DownloadsIPv6List(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	original := downloadIPListFile
	defer func() { downloadIPListFile = original }()
	var gotURL string
	downloadIPListFile = func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error {
		gotURL = url
		if filename != "ipv6.txt" {
			t.Fatalf("download target = %q, want ipv6.txt", filename)
		}
		return os.WriteFile(filename, []byte("2400:cb00::/126\n"), 0o644)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP6(context.Background(), "ipv6.txt", 3, "", "notwork.json", logger)
	if gotURL != IPv6ListURL {
		t.Fatalf("download URL = %q, want %q", gotURL, IPv6ListURL)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2 (2400:cb00::/126 可用地址 .1 .2)", count)
	}
	if len(groups) != 1 || groups[0][0] != "2400:cb00::1" || groups[0][1] != "2400:cb00::2" {
		t.Fatalf("groups = %v, want [[2400:cb00::1 2400:cb00::2]]", groups)
	}
	if _, err := os.Stat("ipv6.txt"); err != nil {
		t.Fatalf("downloaded file missing: %v", err)
	}
}

// 真实 Cloudflare ips-v6 列表（6 个 /32 大段）必须抽样而非全量展开，
// 所有结果均为合法 IPv6 地址且落在对应大段内。
func TestParseIP6FullCloudflareListSamples(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	content := "2400:cb00::/32\n2606:4700::/32\n2803:f800::/32\n2405:b500::/32\n2405:8100::/32\n2c0f:f248::/32\n"
	if err := os.WriteFile("ipv6.txt", []byte(content), 0o644); err != nil {
		t.Fatalf("write ipv6.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count, _ := ParseIP6(context.Background(), "ipv6.txt", 3, "", "notwork.json", logger)
	if len(groups) != 6 {
		t.Fatalf("groups = %d, want 6", len(groups))
	}
	// 每个 /32 抽样 3~4 个（步长桶语义），总数 18~24
	if count < 18 || count > 24 {
		t.Fatalf("count = %d, want 18..24 (sampled, not expanded)", count)
	}
	prefixes := []string{"2400:cb00:", "2606:4700:", "2803:f800:", "2405:b500:", "2405:8100:", "2c0f:f248:"}
	for gi, g := range groups {
		for _, ip := range g {
			parsed := net.ParseIP(ip)
			if parsed == nil || parsed.To4() != nil {
				t.Fatalf("IP %q 不是合法 IPv6 地址", ip)
			}
			if !strings.HasPrefix(ip, prefixes[gi]) {
				t.Fatalf("IP %q 不在第 %d 段 %s 内", ip, gi+1, prefixes[gi])
			}
		}
	}
}
