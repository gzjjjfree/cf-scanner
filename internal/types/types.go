// Package types 存放跨层共享的领域类型（扫描结果、日志接口等），
// 供 scanner（领域层）与 utils（底层工具）共同引用，
// 避免底层 utils 反向依赖领域层 scanner 造成分层倒置。
package types

import (
	"time"

	"github.com/schollz/progressbar/v3"
)

// FinalResult 结构体定义，用于 JSON 和 CSV 导出
type FinalResult struct {
	IP          string    `json:"address"`
	Latency     string    `json:"-"` // 用于展示和 CSV 的字符串
	DownloadMBs float64   `json:"-"` // 下载速度
	RawLatency  int64     `json:"-"` // 内部排序用的数值 (µs，微秒精度避免亚毫秒差异丢失)
	IsSuccess   bool      `json:"-"` // 探测是否成功（跨包可见，故导出）
	CreatedAt   time.Time `json:"-"` // 记录测试时间
}

// IPAddr 是结果/黑名单 JSON 文件中的单个地址条目
// （scanner 的 WS 检测与 utils 的 JSON IP 列表输入共用同一格式）。
type IPAddr struct {
	Address string `json:"address"`
}

// Logger 定义了扫描器与下载/IP 解析所需的日志能力。
// 这是唯一的 Logger 定义：scanner 与 utils 均引用 types.Logger，
// 避免重复定义与两侧方法集不一致。
// 只要任何类型实现了这个 WriteLog/GetTheme/GetColorCodes，就可以传给扫描器与下载流程。
//
// 注意：GetTheme/GetColorCodes 是进度条 UI 关注点，混入本接口是有意为之——
// 日志实现与进度条主题由同一前端（cmd/rootLogger）提供，合并为单一接口
// 可避免再多传一份 UI 配置参数。若未来更换进度条库，只需改 cmd 侧实现
// 与本接口定义，scanner/utils 的调用点不受影响。
type Logger interface {
	WriteLog(string)
	GetTheme() progressbar.Theme // 获取进度条主题
	GetColorCodes() bool
}
