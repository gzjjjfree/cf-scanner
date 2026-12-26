package logwriter

import (
	"strings"
	"sync"
	"testing"
)

// captureLogger 记录所有 WriteLog 调用，用于断言转发内容。
type captureLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (l *captureLogger) WriteLog(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, msg)
}

func (l *captureLogger) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.msgs, "")
}

func TestWriterForwardsBytesToLogger(t *testing.T) {
	l := &captureLogger{}
	w := New(l)

	n, err := w.Write([]byte("progress 50%"))
	if err != nil {
		t.Fatalf("Write 返回错误: %v", err)
	}
	if n != len("progress 50%") {
		t.Errorf("n = %d, want %d（io.Writer 契约要求报告全部写入）", n, len("progress 50%"))
	}
	if got := l.all(); got != "progress 50%" {
		t.Errorf("日志内容 = %q, want %q", got, "progress 50%")
	}
}

func TestWriterMultipleWritesPreserveOrder(t *testing.T) {
	l := &captureLogger{}
	w := New(l)

	for _, s := range []string{"a", "b", "c"} {
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatalf("Write(%q) 失败: %v", s, err)
		}
	}
	if got := l.all(); got != "abc" {
		t.Errorf("日志内容 = %q, want %q", got, "abc")
	}
}

func TestWriterEmptyWrite(t *testing.T) {
	l := &captureLogger{}
	w := New(l)

	n, err := w.Write(nil)
	if err != nil {
		t.Fatalf("Write(nil) 返回错误: %v", err)
	}
	if n != 0 {
		t.Errorf("n = %d, want 0", n)
	}
	if got := l.all(); got != "" {
		t.Errorf("空写入不应产生日志，实际 = %q", got)
	}
}
