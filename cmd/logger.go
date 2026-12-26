package cmd

import (
	"fmt"

	"github.com/schollz/progressbar/v3"
)

// rootLogger 是 cmd 包的前端日志器实现（带 ANSI 颜色码），
// 实现 types.Logger 接口，供 ParseIP/RunScanPool/RunDeepTest/
// DownloadVerifiedExecutable 等使用。
type rootLogger struct {
	Theme progressbar.Theme
}

// WriteLog 实现 types.Logger：直接打印到 stdout。
func (w rootLogger) WriteLog(msg string) {
	fmt.Print(msg)
}

// GetTheme 实现 types.Logger：返回进度条主题。
func (w rootLogger) GetTheme() progressbar.Theme {
	return w.Theme
}

// GetColorCodes 实现 types.Logger：CLI 终端始终启用颜色码。
func (w rootLogger) GetColorCodes() bool {
	return true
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
