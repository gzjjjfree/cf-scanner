package utils

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gzjjjfree/cf-scanner/v2/internal/types"
)

func readJSONAddresses(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取文件失败: %v", err)
	}
	var items []map[string]interface{}
	if err := json.Unmarshal(data, &items); err != nil {
		t.Fatalf("文件不是合法 JSON 数组: %v", err)
	}
	addresses := make([]string, 0, len(items))
	for _, item := range items {
		address, ok := item["address"].(string)
		if !ok {
			t.Fatalf("条目缺少 address 字符串: %v", item)
		}
		addresses = append(addresses, address)
	}
	return addresses
}

func TestAppendToJSONFileDedupesExistingAndNew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")
	if err := AppendToJSONFile(path, []types.FinalResult{{IP: "192.0.2.1"}, {IP: "192.0.2.2"}}, newTestLogger()); err != nil {
		t.Fatalf("首次追加失败: %v", err)
	}

	if err := AppendToJSONFile(path, []types.FinalResult{
		{IP: "192.0.2.2"}, // 已存在
		{IP: "192.0.2.3"},
		{IP: "192.0.2.3"}, // 新数据内部重复
	}, newTestLogger()); err != nil {
		t.Fatalf("追加失败: %v", err)
	}

	got := readJSONAddresses(t, path)
	want := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
	if len(got) != len(want) {
		t.Fatalf("地址数量 = %d, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 条地址 = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestAppendToJSONFileEmptyResultsDoesNotCreateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")

	// 结果为空且文件不存在：不应写盘（避免落盘 "null"）
	if err := AppendToJSONFile(path, nil, newTestLogger()); err != nil {
		t.Fatalf("空结果追加失败: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("空结果不应创建文件, stat err = %v", err)
	}

	// 结果为空切片同样不写盘
	if err := AppendToJSONFile(path, []types.FinalResult{}, newTestLogger()); err != nil {
		t.Fatalf("空切片追加失败: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("空切片不应创建文件, stat err = %v", err)
	}
}

func TestAppendToJSONFileAllDuplicatesDoesNotCreateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")
	if err := AppendToJSONFile(path, []types.FinalResult{{IP: "192.0.2.1"}}, newTestLogger()); err != nil {
		t.Fatalf("首次追加失败: %v", err)
	}

	// 文件存在但新结果全部重复：内容保持不变
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取文件失败: %v", err)
	}
	if err := AppendToJSONFile(path, []types.FinalResult{{IP: "192.0.2.1"}}, newTestLogger()); err != nil {
		t.Fatalf("重复追加失败: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取文件失败: %v", err)
	}
	if !strings.EqualFold(string(before), string(after)) {
		t.Errorf("全部重复时文件内容被改写:\nbefore: %s\nafter: %s", before, after)
	}
}

func TestAppendToJSONFileNormalizesIPv6Forms(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")

	// 模拟旧文件：手工写入非归一化形式（大写/前导零）的地址
	manual := `[{"address":"2001:DB8:0:0:0:0:0:1"}]`
	if err := os.WriteFile(path, []byte(manual), 0644); err != nil {
		t.Fatal(err)
	}

	// 追加同一地址的不同合法文本形式（压缩/小写）与一个新地址：
	// 前两者归一化后与旧文件条目相同，应被去重；新地址正常追加。
	if err := AppendToJSONFile(path, []types.FinalResult{
		{IP: "2001:db8::1"},
		{IP: "2001:0DB8::1"},
		{IP: "2001:db8::2"},
	}, newTestLogger()); err != nil {
		t.Fatalf("追加失败: %v", err)
	}

	got := readJSONAddresses(t, path)
	// 旧文件条目原样保留（不改写历史数据），新条目按归一化形式存储
	want := []string{"2001:DB8:0:0:0:0:0:1", "2001:db8::2"}
	if len(got) != len(want) {
		t.Fatalf("地址数量 = %d, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 条地址 = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestAppendToJSONFileOnlyWritesAddressField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")
	if err := AppendToJSONFile(path, []types.FinalResult{{IP: "192.0.2.1", Latency: "1ms"}}, newTestLogger()); err != nil {
		t.Fatalf("追加失败: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var items []map[string]interface{}
	if err := json.Unmarshal(data, &items); err != nil {
		t.Fatalf("文件不是合法 JSON 数组: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("条目数量 = %d, want 1", len(items))
	}
	if _, exists := items[0]["latency"]; exists {
		t.Errorf("不应写入 omitempty/json:\"-\" 的字段: %v", items[0])
	}
}

func TestAppendToJSONFileLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "okresult.json")
	if err := AppendToJSONFile(path, []types.FinalResult{{IP: "192.0.2.1"}}, newTestLogger()); err != nil {
		t.Fatalf("追加失败: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// 允许目标文件与跨进程锁文件（okresult.json.lock，有意保留，见
	// fileutil.WithFileLockTimeout 注释）；其余临时文件（*.tmp* 等）不允许残留。
	for _, entry := range entries {
		if entry.Name() != "okresult.json" && entry.Name() != "okresult.json.lock" {
			t.Errorf("留下临时文件: %s", entry.Name())
		}
	}
}

func TestAppendToJSONFileInvalidExistingFileIsNotModified(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")
	if err := os.WriteFile(path, []byte("{not json"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := AppendToJSONFile(path, []types.FinalResult{{IP: "192.0.2.1"}}, newTestLogger()); err == nil {
		t.Fatal("期望解析错误，实际返回 nil")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "{not json" {
		t.Errorf("原文件被修改: %q", data)
	}
}

func TestAppendToJSONFileConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")
	const n = 50

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := AppendToJSONFile(path, []types.FinalResult{{IP: fmt.Sprintf("192.0.2.%d", i)}}, newTestLogger()); err != nil {
				t.Errorf("并发追加失败: %v", err)
			}
		}(i)
	}
	wg.Wait()

	got := readJSONAddresses(t, path)
	if len(got) != n {
		t.Fatalf("地址数量 = %d, want %d", len(got), n)
	}
	seen := make(map[string]struct{}, n)
	for _, address := range got {
		if _, exists := seen[address]; exists {
			t.Errorf("重复地址: %s", address)
		}
		seen[address] = struct{}{}
	}
}

func TestSaveToCSVWritesHeaderAndRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out", "result.csv")
	created := time.Date(2026, 12, 26, 3, 51, 4, 0, time.UTC)
	if err := SaveToCSV(path, []types.FinalResult{
		{IP: "192.0.2.1", Latency: "12ms", DownloadMBs: 1.5, CreatedAt: created},
		{IP: "192.0.2.2", Latency: "30ms", DownloadMBs: 0, CreatedAt: created},
	}); err != nil {
		t.Fatalf("SaveToCSV 失败: %v", err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatalf("解析 CSV 失败: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("行数 = %d, want 3: %v", len(rows), rows)
	}
	wantHeader := []string{"IP 地址", "延迟", "下载速度", "时间"}
	if strings.Join(rows[0], "\x00") != strings.Join(wantHeader, "\x00") {
		t.Errorf("表头 = %v, want %v", rows[0], wantHeader)
	}
	if rows[1][0] != "192.0.2.1" || rows[1][1] != "12ms" || rows[1][2] != "1.50" {
		t.Errorf("第 2 行 = %v, want [192.0.2.1 12ms 1.50 ...]", rows[1])
	}
	if rows[2][0] != "192.0.2.2" || rows[2][2] != "0.00" {
		t.Errorf("第 3 行 = %v, want [192.0.2.2 30ms 0.00 ...]", rows[2])
	}
}

func TestSaveToCSVSanitizesFormulaInjection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.csv")
	created := time.Date(2026, 12, 26, 3, 51, 4, 0, time.UTC)
	if err := SaveToCSV(path, []types.FinalResult{
		{IP: "=cmd|' /C calc'!A0", Latency: "1ms", CreatedAt: created},
		{IP: "+1+2", Latency: "2ms", CreatedAt: created},
		{IP: "-2", Latency: "3ms", CreatedAt: created},
		{IP: "@SUM(A1)", Latency: "4ms", CreatedAt: created},
		{IP: "192.0.2.1", Latency: "5ms", CreatedAt: created}, // 正常 IP 不受影响
	}); err != nil {
		t.Fatalf("SaveToCSV 失败: %v", err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatalf("解析 CSV 失败: %v", err)
	}
	if len(rows) != 6 {
		t.Fatalf("行数 = %d, want 6: %v", len(rows), rows)
	}
	for i, want := range []string{"'=cmd|' /C calc'!A0", "'+1+2", "'-2", "'@SUM(A1)", "192.0.2.1"} {
		if got := rows[i+1][0]; got != want {
			t.Errorf("第 %d 行 IP = %q, want %q", i+1, got, want)
		}
	}
}

func TestSaveToCSVReturnsErrorWhenCannotWrite(t *testing.T) {
	dir := t.TempDir()
	// 目标路径是已存在目录，rename 必然失败，应返回错误而不是静默退出；
	// 失败路径不得残留临时文件（fileutil.WriteFileAtomic 的 defer 清理）
	if err := SaveToCSV(dir, nil); err == nil {
		t.Fatal("期望写入目录失败返回错误，实际 nil")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("写入失败后目录应无残留临时文件，实际: %v", entries)
	}
}

// 原子写入回归：SaveToCSV 走 fileutil.WriteFileAtomic（临时文件 + rename），
// 成功后目录中只应有目标文件，不得残留临时文件。
func TestSaveToCSVLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "result.csv")
	if err := SaveToCSV(path, []types.FinalResult{
		{IP: "192.0.2.1", Latency: "1ms", CreatedAt: time.Now()},
	}); err != nil {
		t.Fatalf("SaveToCSV 失败: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "result.csv" {
		t.Errorf("目录应只含 result.csv，实际: %v", entries)
	}
}

// 原子写入回归：SaveToJSON 同样不得残留临时文件。
func TestSaveToJSONLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "result.json")
	if err := SaveToJSON(path, []types.FinalResult{{IP: "192.0.2.1"}}); err != nil {
		t.Fatalf("SaveToJSON 失败: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "result.json" {
		t.Errorf("目录应只含 result.json，实际: %v", entries)
	}
}

// 原子写入回归：覆盖已存在文件时保留其权限（CreateTemp 默认 0600，
// fileutil.WriteFileAtomic 会 chmod 回目标文件原有权限），且内容确实被新数据替换。
func TestSaveToJSONPreservesExistingFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 不支持 POSIX 权限位")
	}
	path := filepath.Join(t.TempDir(), "result.json")
	if err := os.WriteFile(path, []byte("old content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveToJSON(path, []types.FinalResult{{IP: "192.0.2.1"}}); err != nil {
		t.Fatalf("SaveToJSON 失败: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("权限 = %v, want 0600（应保留既有文件权限）", info.Mode().Perm())
	}
	var items []map[string]interface{}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &items); err != nil {
		t.Fatalf("文件不是合法 JSON 数组: %v", err)
	}
	if len(items) != 1 || items[0]["address"] != "192.0.2.1" {
		t.Errorf("内容未被新数据替换: %v", items)
	}
}
