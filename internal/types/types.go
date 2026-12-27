// Package types 存放跨层共享的领域类型（扫描结果、日志接口等），
// 供 scanner（领域层）与 utils（底层工具）共同引用，
// 避免底层 utils 反向依赖领域层 scanner 造成分层倒置。
package types

import "time"

// FinalResult 结构体定义，用于 JSON 和 CSV 导出
type FinalResult struct {
	IP          string    `json:"address"`
	Latency     string    `json:"-"` // 用于展示和 CSV 的字符串
	DownloadMBs float64   `json:"-"` // 下载速度
	RawLatency  int64     `json:"-"` // 内部排序用的数值 (µs，微秒精度避免亚毫秒差异丢失)
	Connected   bool      `json:"-"` // TCP 拨号 + TLS 握手是否成功（跨包可见，故导出）。仅用于区分失败原因：不连通（Connected=false）与连通但延迟超标（Connected=true、IsSuccess=false）
	IsSuccess   bool      `json:"-"` // 扫描是否达标（连通且延迟在阈值内；跨包可见，故导出）。扫描阶段只保留达标结果进入深度测速
	CreatedAt   time.Time `json:"-"` // 记录测试时间
}

// IPAddr 是结果/黑名单 JSON 文件中的单个地址条目
// （scanner 的 WS 检测与 utils 的 JSON IP 列表输入共用同一格式）。
type IPAddr struct {
	Address string `json:"address"`
}

// Logger 定义了扫描器与下载/IP 解析所需的日志能力（仅 WriteLog）。
// 这是唯一的 Logger 定义：scanner 与 utils 均引用 types.Logger，
// 避免重复定义与两侧方法集不一致。
// 只要任何类型实现了 WriteLog，就可以传给扫描器与下载流程。
//
// 进度条 UI 配置（主题/颜色码）不属于日志职责，已从本接口拆出，
// 见 scanner.ProgressUI 与 scanner.ProgressLogger：只有构建进度条的
// RunScanPool/RunDeepTest 需要它们，其余调用方（含测试替身）只需
// 实现 WriteLog，领域层不再依赖具体进度条库。
type Logger interface {
	WriteLog(string)
}
