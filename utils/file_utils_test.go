package utils

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gzjjjfree/cf-scanner/scanner"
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
	if err := AppendToJSONFile(path, []scanner.FinalResult{{IP: "192.0.2.1"}, {IP: "192.0.2.2"}}); err != nil {
		t.Fatalf("首次追加失败: %v", err)
	}

	if err := AppendToJSONFile(path, []scanner.FinalResult{
		{IP: "192.0.2.2"}, // 已存在
		{IP: "192.0.2.3"},
		{IP: "192.0.2.3"}, // 新数据内部重复
	}); err != nil {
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

func TestAppendToJSONFileOnlyWritesAddressField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")
	if err := AppendToJSONFile(path, []scanner.FinalResult{{IP: "192.0.2.1", Latency: "1ms"}}); err != nil {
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
	if err := AppendToJSONFile(path, []scanner.FinalResult{{IP: "192.0.2.1"}}); err != nil {
		t.Fatalf("追加失败: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "okresult.json" {
			t.Errorf("留下临时文件: %s", entry.Name())
		}
	}
}

func TestAppendToJSONFileInvalidExistingFileIsNotModified(t *testing.T) {
	path := filepath.Join(t.TempDir(), "okresult.json")
	if err := os.WriteFile(path, []byte("{not json"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := AppendToJSONFile(path, []scanner.FinalResult{{IP: "192.0.2.1"}}); err == nil {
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
			if err := AppendToJSONFile(path, []scanner.FinalResult{{IP: fmt.Sprintf("192.0.2.%d", i)}}); err != nil {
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
	if err := SaveToCSV(path, []scanner.FinalResult{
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

func TestSaveToCSVReturnsErrorWhenCannotWrite(t *testing.T) {
	dir := t.TempDir()
	// 目标路径是已存在目录，os.Create 必然失败，应返回错误而不是静默退出
	if err := SaveToCSV(dir, nil); err == nil {
		t.Fatal("期望写入目录失败返回错误，实际 nil")
	}
}
