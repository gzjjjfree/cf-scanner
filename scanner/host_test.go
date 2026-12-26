package scanner

import "testing"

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

func TestSniPort(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"example.com", ""},
		{"example.com:8443", "8443"},
		{"example.com:443", "443"},
		{"example.com:8443/path?q=1", "8443"},
		{"https://example.com:8443/api/file?x=1", "8443"},
		{"http://user:pass@example.com:80/path", "80"},
		{"https://[2001:db8::1]:8443/path", "8443"},
		{"[::1]:443", "443"},
		{"2001:db8::1", ""},
		{"speed.cloudflare.com/__down?bytes=100000000", ""},
		{"bad input", ""}, // 解析失败时尽力返回空串
	}
	for _, tt := range tests {
		if got := sniPort(tt.in); got != tt.want {
			t.Errorf("sniPort(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
