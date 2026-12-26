package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsValidWSPath(t *testing.T) {
	valid := []string{
		"/ws",
		"/",
		"/v1/ws",
		"/路径/测试",
		"/ws;param=1", // 分号不改变 URL 结构，允许
	}
	for _, s := range valid {
		if !IsValidWSPath(s) {
			t.Errorf("IsValidWSPath(%q) = false, want true", s)
		}
	}

	invalid := []string{
		"",                // 空串
		"ws",              // 缺少前导 /，拼接后可劫持主机（host@evil.com）
		"@evil.com",       // 直接劫持目标主机
		"/ws@evil.com",    // userinfo 注入
		"/ws?x=1",         // query 注入
		"/ws#frag",        // fragment 注入
		"/ws ",            // 尾部空白
		"/ws\t",           // 制表符
		"/ws\n",           // 换行（CRLF 注入）
		"/ws\r",           // 回车
		"/ws\x00",         // NUL 控制字符
		"/ws\\x",          // 反斜杠
		"//evil.com/ws",   // 协议相对 URL 变形
	}
	for _, s := range invalid {
		if IsValidWSPath(s) {
			t.Errorf("IsValidWSPath(%q) = true, want false", s)
		}
	}
}

func TestCheckClearsInvalidWsconnet(t *testing.T) {
	// 非法路径应被清空并禁用 WS 检测
	conf := ScanConfig{Wsconnet: "/ws?inject=1"}
	conf.Check()
	if conf.Wsconnet != "" {
		t.Errorf("Check() 后 Wsconnet = %q, want 空串", conf.Wsconnet)
	}

	// 合法路径应保留
	conf = ScanConfig{Wsconnet: "/ws"}
	conf.Check()
	if conf.Wsconnet != "/ws" {
		t.Errorf("Check() 后 Wsconnet = %q, want %q", conf.Wsconnet, "/ws")
	}

	// 空值不受影响
	conf = ScanConfig{}
	conf.Check()
	if conf.Wsconnet != "" {
		t.Errorf("Check() 后 Wsconnet = %q, want 空串", conf.Wsconnet)
	}
}

func TestSanitizeOutputPath(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() 失败: %v", err)
	}

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"空串回退默认", "", "result/result"},
		{"点号回退默认", ".", "result/result"},
		{"正常相对路径保留", "result/result", "result/result"},
		{"清洗冗余成分", "./result//./result", "result/result"},
		{"去除首尾空白", "  result/result  ", "result/result"},
		{"相对路径 .. 越界回退", "../evil.json", "result/result"},
		{"嵌套 .. 越界回退", "result/../../evil.json", "result/result"},
		{"工作目录外绝对路径回退", filepath.Join(t.TempDir(), "evil.json"), "result/result"},
		{"工作目录内绝对路径保留", filepath.Join(wd, "okresult.json"), filepath.Join(wd, "okresult.json")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeOutputPath(tc.input, "result/result"); got != tc.want {
				t.Errorf("sanitizeOutputPath(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestCheckSanitizesOutputPaths(t *testing.T) {
	// 越界路径应回退默认值
	conf := ScanConfig{OutPrefix: "../../etc/cron.d/evil", JsonPath: "/tmp/evil.json"}
	conf.Check()
	if conf.OutPrefix != "result/result" {
		t.Errorf("Check() 后 OutPrefix = %q, want %q", conf.OutPrefix, "result/result")
	}
	if conf.JsonPath != "okresult.json" {
		t.Errorf("Check() 后 JsonPath = %q, want %q", conf.JsonPath, "okresult.json")
	}

	// 合法路径应保留（仅清洗）
	conf = ScanConfig{OutPrefix: "./result/result", JsonPath: "./okresult.json"}
	conf.Check()
	if conf.OutPrefix != "result/result" {
		t.Errorf("Check() 后 OutPrefix = %q, want %q", conf.OutPrefix, "result/result")
	}
	if conf.JsonPath != "okresult.json" {
		t.Errorf("Check() 后 JsonPath = %q, want %q", conf.JsonPath, "okresult.json")
	}

	// 空值回退默认
	conf = ScanConfig{}
	conf.Check()
	if conf.OutPrefix != "result/result" || conf.JsonPath != "okresult.json" {
		t.Errorf("Check() 后默认路径 = %q / %q, want result/result / okresult.json", conf.OutPrefix, conf.JsonPath)
	}
}
