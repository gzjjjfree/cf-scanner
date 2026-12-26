package utils

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/schollz/progressbar/v3"
)

type testLogger struct {
	msgs []string
}

func (l *testLogger) WriteLog(msg string) { l.msgs = append(l.msgs, msg) }

func (l *testLogger) GetTheme() progressbar.Theme { return progressbar.Theme{} }

func (l *testLogger) contains(substr string) bool {
	for _, msg := range l.msgs {
		if strings.Contains(msg, substr) {
			return true
		}
	}
	return false
}

func TestBuildIPGroupsSkipsInvalidEntriesAndLogsThem(t *testing.T) {
	logger := &testLogger{}
	groups, count, invalid := buildIPGroups(
		[]string{"192.0.2.0/30", "not-a-cidr", "198.51.100.0/30"},
		false,
		3,
		map[string]struct{}{},
		logger,
	)

	if len(invalid) != 1 || invalid[0] != "not-a-cidr" {
		t.Fatalf("invalid entries = %v, want [not-a-cidr]", invalid)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	if count != 4 {
		t.Fatalf("count = %d, want 4", count)
	}
	if !logger.contains("not-a-cidr") || !logger.contains("已跳过") {
		t.Fatalf("log should report the skipped entry, got: %v", logger.msgs)
	}
}

func TestParseIPAllInvalidEntries(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("not-a-cidr\nalso-bad\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count := ParseIP(context.Background(), "ip.txt", 3, logger)
	if groups != nil || count != 0 {
		t.Fatalf("groups/count = %v/%d, want nil/0", groups, count)
	}
	if !logger.contains("所有条目格式均无效") {
		t.Fatalf("log should explain that every entry is invalid, got: %v", logger.msgs)
	}
	if !logger.contains("not-a-cidr") || !logger.contains("also-bad") {
		t.Fatalf("log should list every invalid entry, got: %v", logger.msgs)
	}
}

func TestParseIPMixedEntriesSkipsOnlyInvalidOnes(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("ip.txt", []byte("192.0.2.0/30\nbogus\n198.51.100.0/30\n"), 0o644); err != nil {
		t.Fatalf("write ip.txt: %v", err)
	}
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	logger := &testLogger{}
	groups, count := ParseIP(context.Background(), "ip.txt", 3, logger)
	if len(groups) != 2 || count != 4 {
		t.Fatalf("groups/count = %v/%d, want 2 groups/4 IPs", groups, count)
	}
	if !logger.contains("1 个格式错误条目已跳过") {
		t.Fatalf("log should report skipped entries, got: %v", logger.msgs)
	}
}

func TestParseIPDownloadsToCustomPath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("notwork.json", []byte("[]"), 0o644); err != nil {
		t.Fatalf("write notwork.json: %v", err)
	}

	target := filepath.Join("nested", "custom-ips.txt")
	original := downloadIPListFile
	defer func() { downloadIPListFile = original }()
	downloadIPListFile = func(ctx context.Context, url, filename string, l Logger) error {
		if filename != target {
			t.Fatalf("download target = %q, want %q", filename, target)
		}
		return os.WriteFile(filename, []byte("192.0.2.0/30\n198.51.100.0/30\n"), 0o644)
	}

	logger := &testLogger{}
	groups, count := ParseIP(context.Background(), target, 3, logger)
	if count != 4 {
		t.Fatalf("count = %d, want 4", count)
	}
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("downloaded file missing at custom path: %v", err)
	}
	if _, err := os.Stat("ip.txt"); !os.IsNotExist(err) {
		t.Fatalf("should not create default ip.txt, err = %v", err)
	}
	if !logger.contains("目标路径: " + target) {
		t.Fatalf("log should report the download target, got: %v", logger.msgs)
	}
}
