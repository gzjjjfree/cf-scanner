package scanner

import (
	"context"
	"testing"
	"time"
)

func TestExtractHost(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com"},
		{"example.com:8443", "example.com"},
		{"example.com/path", "example.com"},
		{"https://example.com/path?q=1", "example.com"},
		{"http://user:pass@example.com:8443/path", "example.com"},
		{"https://[2001:db8::1]:443/path", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"[::1]:443", "::1"},
	}
	for _, tt := range tests {
		got, err := extractHost(tt.in)
		if err != nil {
			t.Errorf("extractHost(%q) 错误: %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("extractHost(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestExtractHostInvalid(t *testing.T) {
	for _, in := range []string{"", "http://", "example.com:badport", "https://[::1"} {
		if got, err := extractHost(in); err == nil {
			t.Errorf("extractHost(%q) = %q, 期望错误", in, got)
		}
	}
}

func TestParseHostURLStripsPortAndKeepsPath(t *testing.T) {
	u, host, err := parseHostURL("https://example.com:8443/api/file?x=1")
	if err != nil {
		t.Fatalf("parseHostURL 失败: %v", err)
	}
	if host != "example.com" {
		t.Errorf("host = %q, want %q", host, "example.com")
	}
	if u.Scheme != "https" || u.Host != "example.com" {
		t.Errorf("URL = %q://%q, want https://example.com", u.Scheme, u.Host)
	}
	if u.Path != "/api/file" || u.RawQuery != "x=1" {
		t.Errorf("Path/RawQuery = %q/%q, want /api/file/x=1", u.Path, u.RawQuery)
	}
}

func TestScanIPInvalidDomainDoesNotPanic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	// 非法 URL 应提前返回 false，不应在 url.Parse 后对 nil 取值
	if res := ScanIP(ctx, "192.0.2.1", "http://[::1", 500*time.Millisecond, 1000); res.isSuccess {
		t.Error("非法域名不应返回成功")
	}
}
