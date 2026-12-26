package notwork

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func writeEntries(t *testing.T, path string, entries []Entry) {
	t.Helper()
	data, err := json.MarshalIndent(entries, "", "    ")
	if err != nil {
		t.Fatalf("marshal test entries: %v", err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatalf("write test file: %v", err)
	}
}

func TestLoadMissingFileReturnsEmptyMap(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultPath)
	got, err := Load(path, time.Now())
	if err != nil {
		t.Fatalf("Load on missing file should succeed with an empty map, got error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty map for missing file, got %v", got)
	}
}

func TestLoadCorruptedFileReturnsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultPath)
	if err := os.WriteFile(path, []byte("{ not json"), 0o644); err != nil {
		t.Fatalf("write corrupted file: %v", err)
	}
	if _, err := Load(path, time.Now()); err == nil {
		t.Fatal("Load should return an error for a corrupted blacklist file")
	}
}

func TestLoadExpiresEntriesAndLegacyFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultPath)
	now := time.Now()
	writeEntries(t, path, []Entry{
		{Address: "10.0.0.1", AddedAt: now.Add(-time.Hour)},
		{Address: "10.0.0.2", AddedAt: now.Add(-DefaultTTL - time.Second)},
		{Address: "10.0.0.4", AddedAt: now.Add(-DefaultTTL)}, // 恰好到期
		{Address: "10.0.0.3"}, // 旧格式：无 added_at
		{Address: ""},         // 空地址
	})

	got, err := Load(path, now)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 valid entry, got %d: %v", len(got), got)
	}
	if _, ok := got["10.0.0.1"]; !ok {
		t.Fatalf("10.0.0.1 should still be valid: %v", got)
	}
}

func TestAddDedupePruneAndCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultPath)
	now := time.Now()

	// 一个有效条目、一个已过期条目。
	writeEntries(t, path, []Entry{
		{Address: "10.0.0.1", AddedAt: now.Add(-time.Hour)},
		{Address: "10.0.0.2", AddedAt: now.Add(-DefaultTTL - time.Hour)},
	})

	added, pruned, total, err := Add(path, []string{"10.0.0.1", "10.0.0.3", "10.0.0.3"}, now)
	if err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	if added != 1 {
		t.Errorf("added = %d, want 1 (duplicate should be ignored)", added)
	}
	if pruned != 1 {
		t.Errorf("pruned = %d, want 1 (expired entry)", pruned)
	}
	if total != 2 {
		t.Errorf("total = %d, want 2", total)
	}

	// 已存在的条目不应刷新记录时间，否则长期故障会永久留在黑名单里。
	added, _, total, err = Add(path, []string{"10.0.0.1"}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("second Add failed: %v", err)
	}
	if added != 0 || total != 2 {
		t.Errorf("second Add: added=%d total=%d, want 0/2", added, total)
	}

	entries, err := read(path)
	if err != nil {
		t.Fatalf("read back failed: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("file has %d entries, want 2", len(entries))
	}
	if entries[0].Address != "10.0.0.3" || !entries[0].AddedAt.Equal(now) {
		t.Errorf("new entry missing or misordered: %+v", entries[0])
	}
	if entries[1].Address != "10.0.0.1" || !entries[1].AddedAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("existing entry timestamp was refreshed: %+v", entries[1])
	}
}

func TestAddCapKeepsNewestEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultPath)
	now := time.Now()

	entries := make([]Entry, 0, MaxEntries)
	for i := 0; i < MaxEntries; i++ {
		entries = append(entries, Entry{
			Address: fmt.Sprintf("192.0.2.%d", i+1),
			AddedAt: now.Add(-time.Duration(MaxEntries-i) * time.Second),
		})
	}
	writeEntries(t, path, entries)

	added, pruned, total, err := Add(path, []string{"203.0.113.254"}, now)
	if err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	if added != 1 || pruned != 1 || total != MaxEntries {
		t.Errorf("Add = (%d, %d, %d), want (1, 1, %d)", added, pruned, total, MaxEntries)
	}

	got, err := Load(path, now)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if _, ok := got["203.0.113.254"]; !ok {
		t.Errorf("newest entry 203.0.113.254 should be kept")
	}
	if _, ok := got["192.0.2.1"]; ok {
		t.Errorf("oldest entry 192.0.2.1 should have been evicted")
	}
}

func TestAddConcurrentNoLostUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultPath)
	const workers, perWorker = 20, 25

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			addrs := make([]string, 0, perWorker)
			for i := 0; i < perWorker; i++ {
				addrs = append(addrs, fmt.Sprintf("10.1.%d.%d", w, i))
			}
			if _, _, _, err := Add(path, addrs, time.Now()); err != nil {
				t.Errorf("Add failed: %v", err)
			}
		}(w)
	}
	wg.Wait()

	entries, err := read(path)
	if err != nil {
		t.Fatalf("read back failed: %v", err)
	}
	if len(entries) != workers*perWorker {
		t.Fatalf("file has %d entries, want %d (lost update?)", len(entries), workers*perWorker)
	}
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if _, exists := seen[entry.Address]; exists {
			t.Errorf("duplicate entry %q", entry.Address)
		}
		seen[entry.Address] = struct{}{}
	}
}

func TestAddCorruptedFileIsNotOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultPath)
	const corrupted = "{ this is not json"
	if err := os.WriteFile(path, []byte(corrupted), 0644); err != nil {
		t.Fatalf("write corrupted file: %v", err)
	}

	if _, _, _, err := Add(path, []string{"10.0.0.1"}, time.Now()); err == nil {
		t.Fatal("Add should fail when the blacklist file is corrupted")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file back: %v", err)
	}
	if string(data) != corrupted {
		t.Errorf("corrupted blacklist was modified: %q", data)
	}
}
