package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

// TestFlagUsagesAligned_ContinuationAlignedWithDescColumn 验证说明文本
// 换行后续行与说明列（第一个字）对齐：所有续行的前导空格数一致，且等于
// 说明列宽度（最长标志前缀显示宽度 + 2）。
func TestFlagUsagesAligned_ContinuationAlignedWithDescColumn(t *testing.T) {
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	fs.StringP("file", "f", "ip.txt", "IPv4 IP 列表文件路径：每行一个 CIDR/单 IP（IPv4 与 IPv6 可混排），或 JSON 数组格式；文件不存在或读取失败时自动下载 Cloudflare 官方 IPv4 列表 (ips-v4) 覆盖到该路径后重新读取。与 --ipv6-file 的组合：两者都指定→合并扫描；仅指定 -f→仅扫描 IPv4；两者都未指定→自动下载官方 IPv4+IPv6 列表合并扫描（路径限制在工作目录内，非法/越界时回退默认值）")

	out := flagUsagesAligned(fs)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("期望说明换行为多行，实际 %d 行:\n%s", len(lines), out)
	}

	// 复算说明列宽度：最长前缀（\x00 前部分）显示宽度 + 2。
	maxlen := 0
	fs.VisitAll(func(f *pflag.Flag) {
		line := flagUsageLine(f)
		sidx := strings.Index(line, "\x00")
		if w := strWidth(line[:sidx]); w > maxlen {
			maxlen = w
		}
	})
	descCol := maxlen + 2

	for i, l := range lines {
		if i == 0 {
			// 首行以标志前缀开头，说明列对齐由续行校验覆盖
			continue
		}
		n := 0
		for _, r := range l {
			if r == ' ' {
				n++
			} else {
				break
			}
		}
		// 续行：必须恰好缩进 descCol 个空格（与说明列第一个字对齐）
		if n != descCol {
			t.Errorf("第 %d 行缩进 %d != descCol %d:\n%s", i, n, descCol, out)
		}
	}
}

// TestWrapUsage_PreservesSpacesAndBreaks 验证 wrapUsage 保留词间空格、
// 在空格处断行且不超宽。
func TestWrapUsage_PreservesSpacesAndBreaks(t *testing.T) {
	usage := "IPv4 IP 列表文件路径：每行一个 CIDR/单 IP（IPv4 与 IPv6 可混排），或 JSON 数组格式"
	out := wrapUsage(usage, 40)
	for _, l := range strings.Split(out, "\n") {
		if w := strWidth(l); w > 40 {
			t.Errorf("行超宽 %d: %q", w, l)
		}
		if strings.Contains(l, "  ") {
			t.Errorf("行内含连续空格: %q", l)
		}
	}
	// 词间空格保留：拼接后不应出现单词粘连
	joined := strings.ReplaceAll(out, "\n", "")
	if !strings.Contains(joined, "IPv4 IP") {
		t.Errorf("词间空格丢失: %q", joined)
	}
}
