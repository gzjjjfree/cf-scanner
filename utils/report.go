package utils

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/gzjjjfree/cf-scanner/internal/fileutil"
	"github.com/gzjjjfree/cf-scanner/internal/types"
)

// sanitizeCSVCell 防止 CSV 公式注入：Excel/LibreOffice 会把以 =、+、-、@、
// 制表符或回车开头的单元格当作公式执行。IP 等字段来自用户可控的 ip.txt/
// 扫描结果，对可疑单元格加单引号前缀，表格软件会将其视为纯文本而不执行。
func sanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// SaveToCSV 保存详细报告；写盘失败时返回错误，避免静默丢数据。
//
// 采用原子写入（同目录临时文件 + rename，见 fileutil.WriteFileAtomic）：
// 写入中途崩溃/断电不会留下截断的 CSV，旧结果文件始终保持完整。
func SaveToCSV(filename string, data []types.FinalResult) error {
	// 1. 先把完整 CSV 序列化到内存，再原子落盘（目录由 WriteFileAtomic 创建）
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	if err := writer.Write([]string{"IP 地址", "延迟", "下载速度", "时间"}); err != nil {
		return fmt.Errorf("写入 CSV 失败: %v", err)
	}
	for _, r := range data {
		if err := writer.Write([]string{
			sanitizeCSVCell(r.IP),
			sanitizeCSVCell(r.Latency),
			fmt.Sprintf("%.2f", r.DownloadMBs),
			r.CreatedAt.Format("2006-01-02 15:04:05"), // Go 的标准时间格式化写法
		}); err != nil {
			return fmt.Errorf("写入 CSV 失败: %v", err)
		}
	}

	// csv.Writer 缓冲写入，必须 Flush 并检查 Error 才能确认序列化成功
	writer.Flush()
	if err := writer.Error(); err != nil {
		return fmt.Errorf("刷新 CSV 失败: %v", err)
	}

	// 2. 原子写入：临时文件 + rename，不覆盖写入原文件
	return fileutil.WriteFileAtomic(filename, buf.Bytes())
}

// SaveToJSON 仅保存地址列表；写盘失败时返回错误，与 SaveToCSV 保持一致，
// 避免调用方无法感知导致静默丢数据。
//
// 采用原子写入（同目录临时文件 + rename，见 fileutil.WriteFileAtomic）：
// 写入中途崩溃/断电不会留下截断的 JSON，旧结果文件始终保持完整。
func SaveToJSON(filename string, data []types.FinalResult) error {
	// 1. 先把完整 JSON 序列化到内存，再原子落盘（目录由 WriteFileAtomic 创建）。
	// 只需要 JSON 里显示 address 字段，
	// FinalResult 的其他字段在定义时均标记为 json:"-"，序列化时会被省略
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetIndent("", "    ")
	if err := encoder.Encode(data); err != nil {
		return fmt.Errorf("写入 JSON 失败: %v", err)
	}

	// 2. 原子写入：临时文件 + rename，不覆盖写入原文件
	return fileutil.WriteFileAtomic(filename, buf.Bytes())
}

// appendJSONMu 保证同一进程内 AppendToJSONFile 的读-改-写串行化，
// 避免并发调用时互相覆盖已经读到的内容。
var appendJSONMu sync.Mutex

// AppendToJSONFile 追加保存到指定 JSON 文件（按 address 去重）。
// l 是日志器：解析失败等告警经它输出，与包内其他函数保持一致
// （调用方传入前端 logger，避免直接 fmt.Printf 绕过前端输出通道）。
//
// 写入先写同目录临时文件再 os.Rename 覆盖目标，目标文件始终是完整的 JSON
// 数组；写入中途进程崩溃也不会留下半截文件。
//
// 读-改-写受两层锁保护：进程内 appendJSONMu（同进程并发）+
// fileutil.WithFileLock 的跨进程 flock（多实例同时写同一文件），
// 防止 okresult.json 被并发写坏。
func AppendToJSONFile(path string, newResults []types.FinalResult, l types.Logger) error {
	appendJSONMu.Lock()
	defer appendJSONMu.Unlock()

	return fileutil.WithFileLock(path, func() error {
		return appendJSONEntries(path, newResults, l)
	})
}

// appendJSONEntries 是 AppendToJSONFile 的读-改-写实现
// （调用方必须已持有进程内锁与文件锁）。
func appendJSONEntries(path string, newResults []types.FinalResult, l types.Logger) error {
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
			l.WriteLog(fmt.Sprintf("警告: 原文件格式不兼容: %v\n", err))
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
	return fileutil.WriteFileAtomic(path, updatedJSON)
}
