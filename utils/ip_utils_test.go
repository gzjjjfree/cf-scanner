package utils

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gzjjjfree/cf-scanner/internal/notwork"
	"github.com/schollz/progressbar/v3"
)

type testLogger struct {
	msgs []string
}

func (l *testLogger) WriteLog(msg string) { l.msgs = append(l.msgs, msg) }

func (l *testLogger) GetTheme() progressbar.Theme { return progressbar.Theme{} }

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
	groups, count := ParseIP(context.Background(), "ip.txt", 3, logger)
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
	groups, count := ParseIP(context.Background(), "ip.txt", 3, logger)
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
	downloadIPListFile = func(ctx context.Context, url, filename string, l Logger) error {
		if filename != target {
			t.Fatalf("download target = %q, want %q", filename, target)
		}
		return os.WriteFile(filename, []byte("192.0.2.0/30\n198.51.100.0/30\n"), 0o644)
	}

	logger := &testLogger{}
	groups, count := ParseIP(context.Background(), target, 3, logger)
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
	groups, count := ParseIP(context.Background(), "ip.txt", 3, logger)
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
	groups, count := ParseIP(context.Background(), "ip.txt", 3, logger)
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
	groups, count := ParseIP(context.Background(), "ip.txt", 3, logger)
	if count != 1 {
		t.Fatalf("count = %d, want 1 (blacklisted 192.0.2.1 should be filtered)", count)
	}
	if len(groups) != 1 || len(groups[0]) != 1 || groups[0][0] != "192.0.2.2" {
		t.Fatalf("groups = %v, want [[192.0.2.2]]", groups)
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
		if span.count != tc.count || span.first.String() != tc.first || span.last.String() != tc.last {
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
	if want := uint64(1<<24 - 2); span.count != want {
		t.Fatalf("count = %d, want %d", span.count, want)
	}
	if span.first.String() != "10.0.0.1" || span.last.String() != "10.255.255.254" {
		t.Fatalf("span = [%s..%s], want [10.0.0.1..10.255.255.254]", span.first, span.last)
	}
}

// IPv6 小区间与超大段（计数封顶 MaxUint64）都必须正确处理，抽样不得溢出或死循环。
func TestParseIPSpanIPv6(t *testing.T) {
	span, err := parseIPSpan("2001:db8::/126")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	if span.count != 2 || span.first.String() != "2001:db8::1" || span.last.String() != "2001:db8::2" {
		t.Fatalf("span = count %d [%s..%s], want count 2 [2001:db8::1..2001:db8::2]",
			span.count, span.first, span.last)
	}

	// 2001:db8::/32 有 2^96 个地址，计数封顶为 MaxUint64（可用区间 = 封顶值 - 2）
	span, err = parseIPSpan("2001:db8::/32")
	if err != nil {
		t.Fatalf("parseIPSpan: %v", err)
	}
	if span.count != math.MaxUint64-2 {
		t.Fatalf("count = %d, want capped %d", span.count, uint64(math.MaxUint64)-2)
	}
	if span.first.String() != "2001:db8::1" {
		t.Fatalf("first = %s, want 2001:db8::1", span.first)
	}
	got := sampleRange(span, 10, map[string]struct{}{})
	if len(got) < 10 || len(got) > 11 {
		t.Fatalf("sampleRange len = %d, want 10..11", len(got))
	}
	for _, ip := range got {
		if !strings.HasPrefix(ip, "2001:db8:") {
			t.Fatalf("sampled %q outside 2001:db8::/32", ip)
		}
	}
}

// 回归保护：/8 大段必须在数值区间上抽样而不是全量展开
//（旧实现会物化 1600 万个 IP 字符串，数百 MB 内存 + 长时间 GC 停顿）。
func TestBuildIPGroupsLargeCIDRSamplesWithoutExpanding(t *testing.T) {
	logger := &testLogger{}
	groups, count, invalid := buildIPGroups(
		[]string{"10.0.0.0/8"},
		false,
		500,
		map[string]struct{}{},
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
	groups, count := ParseIP(context.Background(), "ip.txt", 500, logger)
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
