package cmd

import (
	"fmt"
	"os"

	"github.com/schollz/progressbar/v3"
)

// rootLogger 是 cmd 包的前端日志器实现（带 ANSI 颜色码），
// 同时实现 types.Logger（WriteLog）与 scanner.ProgressUI
// （GetTheme/GetColorCodes），组合满足 scanner.ProgressLogger，
// 供 ParseIP/RunScanPool/RunDeepTest/DownloadVerifiedExecutable 等使用。
type rootLogger struct {
	Theme progressbar.Theme
}

// WriteLog 实现 types.Logger：直接打印到 stdout。
func (w rootLogger) WriteLog(msg string) {
	fmt.Print(msg)
}

// GetTheme 实现 scanner.ProgressUI：返回进度条主题。
func (w rootLogger) GetTheme() progressbar.Theme {
	return w.Theme
}

// GetColorCodes 实现 scanner.ProgressUI：CLI 终端始终启用颜色码。
func (w rootLogger) GetColorCodes() bool {
	return true
}

// printErr 把错误类消息写到 stderr（与 cobra 自身的 "Error: ..." 输出同流）。
// CLI 惯例：stdout 承载正常输出/进度，stderr 承载错误，这样 `2>err.log`
// 能捕获错误、管道输出不会混入错误信息。types.Logger 接口只有 WriteLog
// （stdout 日志流，进度条也经它渲染），错误分流是 cmd 前端层的职责，
// 故不扩展接口，由本 helper 统一处理。
func printErr(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format, args...)
}

// cliLogger 是 cmd 包唯一的日志器实例（原导出名 RootLogger，
// 仅包内使用，故非导出化）。
var cliLogger = rootLogger{
	Theme: progressbar.Theme{
		Saucer:        "[green]=[reset]",
		SaucerHead:    "[cyan]>[reset]",
		SaucerPadding: " ",
		BarStart:      "[blue][[reset]",
		BarEnd:        "[blue]][reset]",
	},
}
