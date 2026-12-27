// Package notwork 管理 notwork.json 黑名单。
//
// 黑名单条目会记录被标记失效的时间，超过 TTL 后自动失效；
// 同时限制最大条数，超出时淘汰最旧条目。写入通过临时文件 + 原子重命名，
// 并在进程内加互斥锁 + 跨进程文件锁（fileutil.WithFileLockTimeout），避免
// 并发写入互相覆盖或产生不完整的文件。
package notwork

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gzjjjfree/cf-scanner/v2/internal/fileutil"
)

const (
	// DefaultTTL 是黑名单条目的默认有效期（24 小时）。
	DefaultTTL = 24 * time.Hour

	// MaxEntries 是黑名单最大条数；超过时淘汰最旧条目，防止文件无限增长。
	MaxEntries = 1000
)

// Entry 黑名单中的一条记录。AddedAt 记录该 IP 被记录的时间。
// 旧版本写入的条目不含 AddedAt，加载时会被视为已过期并清理。
type Entry struct {
	Address string    `json:"address"`
	AddedAt time.Time `json:"added_at"`
}

// mu 保证同一进程内读-改-写不会并发交错。
// 实际文件写入使用临时文件 + 原子 rename，确保读者总是看到完整的旧内容或新内容。
var mu sync.Mutex

// NormalizeAddress 规范化 IP 地址的文本表示：可解析的地址统一为
// net.IP.String() 的标准形式（IPv6 压缩/大小写/前导零归一，IPv4-mapped
// 形式转为点分十进制），无法解析的输入 trim 后原样返回。
//
// 黑名单的读写两侧（Load/Add）都必须经它规范化：IPv6 同一地址存在多种
// 合法文本形式（如 "2001:0DB8::1" 与 "2001:db8::1"），若不归一，
// 去重会失效（同一地址重复记录）且过滤会漏判（抽样结果与黑名单
// 文本形式不一致时无法命中）。
func NormalizeAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return addr
}

// Load 读取黑名单，仅返回尚未过期的 IP 及其记录时间。
// 文件不存在时返回空 map（首次运行属正常情况）；文件损坏或无法读取时返回错误，
// 调用方不得把该错误降级为"空黑名单继续"，否则过滤会静默失效。
func Load(path string, now time.Time) (map[string]time.Time, error) {
	entries, err := read(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]time.Time{}, nil
		}
		return nil, err
	}

	valid := make(map[string]time.Time, len(entries))
	for _, entry := range entries {
		addr := NormalizeAddress(entry.Address)
		if addr == "" || entry.AddedAt.IsZero() {
			// 无时间戳的旧条目无法判断是否已过期，按过期处理。
			continue
		}
		if now.Sub(entry.AddedAt) >= DefaultTTL {
			continue
		}
		valid[addr] = entry.AddedAt
	}
	return valid, nil
}

// addLockTimeout 是 Add 等待跨进程文件锁的有界超时：另一进程持锁卡死时
// 不再无限阻塞（扫描收尾 SaveNotWork 会随之无限挂起），超时后放弃本次
// 写入并返回错误——调用方记日志后继续，notwork.json 保持旧内容不变。
const addLockTimeout = 10 * time.Second

// Add 将 IP 加入黑名单，清理过期/无时间戳条目，并限制条数上限。
// 已存在且未过期的 IP 不会更新记录时间（避免持续失败导致条目永不过期）。
// 返回新增条数、清理/淘汰条数和最终条数。
//
// 读-改-写受两层锁保护：进程内 mu（同进程并发）+ fileutil.WithFileLockTimeout
// 的跨进程 flock（多实例同时写同一文件），防止 notwork.json 被并发写坏。
// 文件锁为有界等待（addLockTimeout）：另一进程持锁卡死时本函数在超时后
// 返回错误，而不是无限挂起扫描收尾流程。
// 注意：Windows 上跨进程 flock 不可用（fileutil.LockSupported 为 false，
// 退化为 no-op），仅进程内 mu 生效，多实例并发写仍不安全。
func Add(path string, addrs []string, now time.Time) (added, pruned, total int, err error) {
	mu.Lock()
	defer mu.Unlock()

	lockErr := fileutil.WithFileLockTimeout(path, addLockTimeout, func() error {
		var innerErr error
		added, pruned, total, innerErr = addEntries(path, addrs, now)
		return innerErr
	})
	if lockErr != nil {
		return 0, 0, 0, lockErr
	}
	return added, pruned, total, nil
}

// addEntries 是 Add 的读-改-写实现（调用方必须已持有进程内锁与文件锁）。
func addEntries(path string, addrs []string, now time.Time) (added, pruned, total int, err error) {
	entries, readErr := read(path)
	if readErr != nil && !os.IsNotExist(readErr) {
		// 文件损坏或不可读：不要覆盖，以免丢失现有黑名单。
		return 0, 0, 0, fmt.Errorf("黑名单 %s 无法安全写入（%v），已跳过本次写入", path, readErr)
	}
	if entries == nil {
		entries = []Entry{}
	}

	valid := make(map[string]time.Time, len(entries))
	for _, entry := range entries {
		addr := NormalizeAddress(entry.Address)
		if addr == "" || entry.AddedAt.IsZero() {
			pruned++
			continue
		}
		if now.Sub(entry.AddedAt) >= DefaultTTL {
			pruned++
			continue
		}
		valid[addr] = entry.AddedAt
	}

	for _, raw := range addrs {
		// 规范化后去重：同一地址的不同文本形式（IPv6 大小写/压缩/前导零）
		// 视为同一条目，避免重复记录。
		addr := NormalizeAddress(raw)
		if addr == "" {
			continue
		}
		if _, exists := valid[addr]; exists {
			continue
		}
		valid[addr] = now
		added++
	}

	// 按 AddedAt 降序排序，最新条目在前；超出上限的从尾部删除（即淘汰最旧）。
	all := make([]Entry, 0, len(valid))
	for addr, addedAt := range valid {
		all = append(all, Entry{Address: addr, AddedAt: addedAt})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].AddedAt.Equal(all[j].AddedAt) {
			return all[i].Address < all[j].Address
		}
		return all[i].AddedAt.After(all[j].AddedAt)
	})
	if len(all) > MaxEntries {
		pruned += len(all) - MaxEntries
		all = all[:MaxEntries]
	}

	if added == 0 && pruned == 0 {
		return 0, 0, len(valid), nil
	}

	if err := write(path, all); err != nil {
		return 0, 0, 0, err
	}
	return added, pruned, len(all), nil
}

func read(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return []Entry{}, nil
	}

	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", path, err)
	}
	return entries, nil
}

func write(path string, entries []Entry) error {
	data, err := json.MarshalIndent(entries, "", "    ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".notwork-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// 保留目标文件现有权限（与 fileutil.WriteFileAtomic 策略一致）；
	// 目标不存在时回退 0644。
	mode := os.FileMode(0644)
	if info, statErr := os.Stat(path); statErr == nil {
		mode = info.Mode().Perm()
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	removeTemp = false
	return nil
}
