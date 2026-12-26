// Package logwriter 提供将日志器适配为 io.Writer 的公共实现。
//
// 进度条等库需要 io.Writer 输出；而本项目的日志器实现为 types.Logger，
// 其 WriteLog 方法接收 string。各原本各自定义的 writerWrapper 行为一致，
// 现统一到本包，避免定义漂移。
package logwriter

// Logger 是进度条适配器所需的最小日志接口。
// types.Logger 包含 WriteLog，因此可直接传入；该接口只要求 WriteLog，
// 避免 logwriter 反向依赖调用方造成导入环。
type Logger interface {
	WriteLog(msg string)
}

// Writer 将日志器适配为 io.Writer：进度条渲染产生的字节原样转发为日志。
type Writer struct {
	l Logger
}

// New 创建日志器适配器。
func New(l Logger) Writer {
	return Writer{l: l}
}

// Write 实现 io.Writer，将数据转发为日志并报告全部写入成功。
func (w Writer) Write(p []byte) (n int, err error) {
	// 将进度条发送过来的 []byte 转换为 string，并调用日志方法
	w.l.WriteLog(string(p))

	return len(p), nil
}
