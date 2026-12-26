package utils

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gzjjjfree/cf-scanner/internal/notwork"
	"github.com/gzjjjfree/cf-scanner/internal/types"
)

// ipListDownloader 下载 Cloudflare IP 列表；expectedSHA256 为空表示不校验，
// 非空时必须在目标文件落盘前校验 SHA-256（不匹配则丢弃临时文件并返回错误）。
type ipListDownloader func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error

// Cloudflare 官方 IP 列表下载地址：ipFile 不存在时自动下载兜底使用。
// IPv4 与 IPv6 列表分别对应 ips-v4 / ips-v6。
const (
	IPv4ListURL = "https://www.cloudflare.com/ips-v4"
	IPv6ListURL = "https://www.cloudflare.com/ips-v6"
)

// downloadIPListFile 允许测试替换实际的下载实现。
// 默认实现委托给 downloadToFile，按 expectedSHA256 校验后才原子替换目标文件。
var downloadIPListFile ipListDownloader = func(ctx context.Context, url, filename, expectedSHA256 string, l types.Logger) error {
	if expectedSHA256 == "" {
		return DownloadFile(ctx, url, filename, l)
	}
	return downloadToFile(ctx, url, filename, expectedSHA256, 0644, l)
}

// ParseIP 读取 IPv4 地址列表文件（每行 CIDR/单 IP，或 JSON 格式）；
// 文件不存在时自动下载 Cloudflare 官方 IPv4 列表（IPv4ListURL）到该路径后重新读取。
// blacklistPath 为黑名单文件路径（--blacklist-path）：非空时读取并过滤其中的
// 失效 IP；空串（默认）时黑名单功能关闭——不读取、不过滤、损坏文件也不中止。
// error 非 nil 表示读取/下载/黑名单等基础性失败（原因已通过 logger 输出），
// 此时返回 nil/0；error 为 nil 且返回 0 个 IP 表示文件本身没有可扫描条目
// （为空/条目全部无效/全部被黑名单过滤），调用方可据此区分两类消息。
func ParseIP(ctx context.Context, ipFile string, testCount int, expectedSHA256 string, blacklistPath string, l types.Logger) ([][]string, int, error) {
	return parseIP(ctx, ipFile, testCount, expectedSHA256, IPv4ListURL, blacklistPath, l)
}

// ParseIP6 读取 IPv6 地址列表文件；文件不存在时自动下载 Cloudflare
// 官方 IPv6 列表（IPv6ListURL）到该路径后重新读取。
// 条目支持 IPv6 CIDR、单个 IPv6 地址及 JSON 格式，语义与 ParseIP 一致
// （含 blacklistPath 黑名单开关语义）。
func ParseIP6(ctx context.Context, ipFile string, testCount int, expectedSHA256 string, blacklistPath string, l types.Logger) ([][]string, int, error) {
	return parseIP(ctx, ipFile, testCount, expectedSHA256, IPv6ListURL, blacklistPath, l)
}

func parseIP(ctx context.Context, ipFile string, testCount int, expectedSHA256, downloadURL, blacklistPath string, l types.Logger) ([][]string, int, error) {
	// --- 读取黑名单（blacklistPath 为空时跳过：不读取、不过滤、不因损坏中止） ---
	// 启用时黑名单读取失败必须中止：若退化为空黑名单继续扫描，
	// 用户会以为过滤生效，实际已标记失效的 IP 全部被重新扫描。
	var blacklist map[string]struct{}
	if blacklistPath != "" {
		var err error
		blacklist, err = readBlacklist(blacklistPath)
		if err != nil {
			l.WriteLog(fmt.Sprintf("读取黑名单 %s 失败: %v\n黑名单文件损坏或无法读取，过滤功能无法生效，扫描已终止。\n请修复或删除 %s 后重试。\n", blacklistPath, err, blacklistPath))
			return nil, 0, fmt.Errorf("读取黑名单失败: %w", err)
		}
	}

	// 读取并解析 IP 段文件
	cidrList, isJSONInput, err := ReadLines(ipFile)
	if err != nil {
		if !os.IsNotExist(err) {
			// 文件存在但无法读取（权限、路径不是文件等），不要覆盖用户的数据
			l.WriteLog(fmt.Sprintf("无法读取 IP 文件 %s: %v\n请检查文件路径、权限及文件格式\n", ipFile, err))
			return nil, 0, fmt.Errorf("无法读取 IP 文件 %s: %w", ipFile, err)
		}

		l.WriteLog(fmt.Sprintf("读取 IP 文件出错, 正下载 IP 文件重新读取......！\n目标路径: %s\n", ipFile))
		if dir := filepath.Dir(ipFile); dir != "." {
			if merr := os.MkdirAll(dir, 0o755); merr != nil {
				l.WriteLog(fmt.Sprintf("无法创建 IP 文件所在目录 %s: %v\n", dir, merr))
				return nil, 0, fmt.Errorf("无法创建 IP 文件所在目录 %s: %w", dir, merr)
			}
		}
		wantDigest, normErr := normalizeSHA256(expectedSHA256)
		if normErr != nil {
			l.WriteLog(fmt.Sprintf("IP 列表校验和配置无效：%v\n请提供 64 位十六进制 SHA256（可带 sha256: 前缀），扫描已终止。\n", normErr))
			return nil, 0, fmt.Errorf("IP 列表校验和配置无效: %w", normErr)
		}
		derr := downloadIPListFile(ctx, downloadURL, ipFile, wantDigest, l)
		if derr != nil {
			// 用哨兵错误判定校验失败分支，不依赖 download.go 的错误文案字面量
			if wantDigest != "" && errors.Is(derr, ErrChecksumMismatch) {
				l.WriteLog(fmt.Sprintf("IP 文件 SHA256 校验失败，已丢弃新下载且未写入 %s：%v\n请确认 --ip-list-sha256 是否正确；如 Cloudflare 已更新列表，请先自行下载并确认内容后再设置新的摘要\n", ipFile, derr))
			} else {
				l.WriteLog(fmt.Sprintf("无法下载 IP 文件: %v\n请多尝试几次或自行下载: %s\n目标路径: %s", derr, downloadURL, ipFile))
			}
			return nil, 0, fmt.Errorf("无法下载 IP 文件: %w", derr)
		}
		cidrList, isJSONInput, err = ReadLines(ipFile)
		if err != nil {
			l.WriteLog(fmt.Sprintf("无法读取 IP 文件 %s: %v\n请检查文件路径及文件格式\n", ipFile, err))
			return nil, 0, fmt.Errorf("无法读取 IP 文件 %s: %w", ipFile, err)
		}
	}

	// 每段分别取样
	ipGroups, actualTaskCount, invalidEntries := buildIPGroups(cidrList, isJSONInput, testCount, blacklist, blacklistPath != "", l)
	if len(invalidEntries) > 0 {
		l.WriteLog(fmt.Sprintf("IP 解析完成：共 %d 个条目，其中 %d 个格式错误条目已跳过（请检查 IP 文件）\n", len(cidrList), len(invalidEntries)))
		if len(invalidEntries) == len(cidrList) {
			l.WriteLog("IP 文件中所有条目格式均无效，没有可扫描的 IP，结束扫描！\n")
		}
	}

	logMsg := fmt.Sprintf("解析完成，总计 %d 个 IP，开始随机抽样扫描...\n", actualTaskCount)
	l.WriteLog(logMsg)
	return ipGroups, actualTaskCount, nil
}

// defaultSampleCount 是 buildIPGroups 在 testCount 无效（≤0，直接调用兼容分支）
// 时回退的默认抽样数，与 ScanConfig.Check() 的 TestNum 默认值一致。
const defaultSampleCount = 500

// buildIPGroups 逐条解析 CIDR/IP 并按需取样。
// 格式错误的条目会记录日志并收集到 invalidEntries 中，确保不会被静默跳过。
// 大段不再全量展开：先把条目解析为可用 IP 区间（parseIPSpan，O(1)），
// 区间超过抽样目标时直接在数值区间上按随机步长抽样（sampleRange，O(testCount) 内存），
// 避免 /8 这类大段物化上千万个 IP 字符串（数百 MB 内存 + 长时间 GC 停顿）。
// useBlacklist 为 false 时 blacklist 应为 nil（不过滤），抽样日志也不提示
// "已剔除黑名单"，避免误导。
func buildIPGroups(cidrList []string, isJSONInput bool, testCount int, blacklist map[string]struct{}, useBlacklist bool, l types.Logger) ([][]string, int, []string) {
	var ipGroups [][]string
	var invalidEntries []string

	// testCount <= 0（直接调用兼容分支；CLI 入口经 ScanConfig.Check() 保证
	// testCount ∈ [1, 5000]）：不再全量物化——大段（如 /8）会物化上千万个
	// IP 导致 OOM。统一回退默认抽样数并记录告警，语义从"全量测试"改为
	// "默认抽样"，对直接调用方是安全兜底而非静默行为变化。
	target := uint64(testCount)
	sampleTarget := testCount
	if testCount <= 0 {
		target = uint64(defaultSampleCount)
		sampleTarget = defaultSampleCount
		l.WriteLog(fmt.Sprintf("抽样数 %d 无效，已按默认值 %d 抽样（大段不再全量物化，避免内存溢出）\n", testCount, defaultSampleCount))
	}

	for i, cidr := range cidrList {
		span, err := parseIPSpan(cidr)
		if err != nil {
			// 格式错误的条目不能静默跳过，必须告知用户该条目未被扫描
			l.WriteLog(fmt.Sprintf("IP 条目 [%d] [%s] 格式无效，已跳过: %v\n", i+1, cidr, err))
			invalidEntries = append(invalidEntries, cidr)
			continue
		}

		var group []string
		if span.count <= target {
			// 区间不超过抽样目标：全部展开（数量 ≤ testCount，内存可控），
			// 保持原有"先过滤黑名单、再全量测试"的语义
			group = filterBlacklist(expandSpan(span), blacklist)
		} else {
			// 大段：直接在数值区间上随机抽样，不物化整个网段
			group = sampleRange(span, sampleTarget, blacklist)
		}

		// 如果该段过滤后没有剩余 IP，直接跳过
		if len(group) == 0 {
			continue
		}

		if isJSONInput {
			// json 文件全部 ip 读入groups[0]
			if len(ipGroups) == 0 {
				ipGroups = [][]string{{}}
			}
			ipGroups[0] = append(ipGroups[0], group...)
			// l.WriteLog(fmt.Sprintf("JSON 输入: IP 段 [%v] 过滤后剩余 %v 个 IP (已剔除黑名单)\n", cidr, len(group)))
		} else {
			// 每个 ip 段分别取样；黑名单禁用时不提示"已剔除黑名单"，避免误导
			if useBlacklist {
				l.WriteLog(fmt.Sprintf("IP 段 [%v] 随机抽样数为: %v (已剔除黑名单)\n", cidr, len(group)))
			} else {
				l.WriteLog(fmt.Sprintf("IP 段 [%v] 随机抽样数为: %v\n", cidr, len(group)))
			}
			// 二维切片 ipGroups 的每个切片都是一个 ip 段取样的结果
			ipGroups = append(ipGroups, group)
		}
	}

	// 预计算总数
	actualTaskCount := 0
	for _, g := range ipGroups {
		actualTaskCount += len(g)
	}

	return ipGroups, actualTaskCount, invalidEntries
}

// readBlacklist 读取指定的 JSON 文件中的黑名单 IP，并返回一个包含这些 IP 的 map。
// 已过期或无记录时间（旧格式）的条目会被忽略，避免永久拉黑。
// 文件不存在时返回空黑名单；文件损坏或无法读取时返回错误——
// 调用方必须中止扫描，绝不能退化为空黑名单继续，否则用户会误以为过滤生效而实际全部放行。
func readBlacklist(filename string) (map[string]struct{}, error) {
	valid, err := notwork.Load(filename, time.Now())
	if err != nil {
		return nil, err
	}

	blacklist := make(map[string]struct{}, len(valid))
	for ip := range valid {
		blacklist[ip] = struct{}{}
	}
	return blacklist, nil
}

// readLines 从文件中读取所有行
func ReadLines(path string) ([]string, bool, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}

	trimmed := strings.TrimSpace(string(content))
	isJSON := strings.HasPrefix(trimmed, "[")
	var ips []string

	// --- 逻辑判断：如果是 JSON 格式 ---
	// 以 [ 开头但反序列化失败时必须返回明确错误，绝不能静默降级为逐行文本解析：
	// 否则 JSON 的每一行都会被当作"IP"条目，产生大量"格式无效"报错，令用户困惑。
	if isJSON {
		var items []types.IPAddr
		if err := json.Unmarshal(content, &items); err != nil {
			return nil, false, fmt.Errorf("文件以 \"[\" 开头，疑似 JSON 格式，但解析失败: %v（请检查文件内容是否为合法的 JSON 数组）", err)
		}
		for _, item := range items {
			if item.Address != "" {
				ips = append(ips, item.Address)
			}
		}
		return ips, isJSON, nil
	}

	// --- 逻辑判断：如果是普通文本格式 ---
	scanner := bufio.NewScanner(strings.NewReader(trimmed))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			ips = append(ips, line)
		}
	}
	return ips, false, scanner.Err()
}

// ParseCIDR 将网段（如 1.1.1.0/24）解析为具体的 IP 列表。
// 注意：该函数会物化整个网段，仅适用于小段；扫描主路径（buildIPGroups）
// 已改为区间化抽样（parseIPSpan + sampleRange），不再调用它，
// 避免 /8 这类大段全量展开（上千万个 IP 字符串，数百 MB 内存 + 长时间 GC 停顿）。
func ParseCIDR(cidr string) ([]string, error) {
	span, err := parseIPSpan(cidr)
	if err != nil {
		return nil, err
	}
	return expandSpan(span), nil
}

// ipSpan 表示一个条目（单个 IP 或 CIDR 网段）剔除网络地址与广播地址后的
// 可用 IP 区间 [first, last]（闭区间）。
type ipSpan struct {
	first net.IP
	last  net.IP
	count uint64 // 区间内地址数量；超出 uint64 表示范围时封顶为 math.MaxUint64（仅超大 IPv6 段）
}

// parseIPSpan 将单个条目解析为可用 IP 区间，不展开整个网段。
// 网段地址数 > 2 时剔除网络地址与广播地址（与旧 ParseCIDR 的
// ips[1:len-1] 一致）；单个 IP 返回自身。大段（如 /8）因此可以
// O(1) 处理，而不必物化上千万个 IP 字符串。
// 注意 /31（恰 2 个地址）是例外：旧 ParseCIDR 的 ips[1:len-1] 会返回
// 空列表，本实现保留两端地址（点对点链路两端均可用）；对 Cloudflare
// 场景无实际影响，但语义与旧实现不完全一致，特此说明。
func parseIPSpan(cidr string) (ipSpan, error) {
	if !strings.Contains(cidr, "/") {
		ip := net.ParseIP(cidr)
		if ip == nil {
			return ipSpan{}, fmt.Errorf("无效格式")
		}
		return ipSpan{first: ip, last: ip, count: 1}, nil
	}

	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return ipSpan{}, err
	}
	network := ip.Mask(ipnet.Mask)
	if network == nil {
		return ipSpan{}, fmt.Errorf("无效格式")
	}

	// 广播地址 = 网络地址 | 掩码取反
	last := make(net.IP, len(network))
	copy(last, network)
	for j := range last {
		last[j] |= ^ipnet.Mask[j]
	}

	blockCount := ipCount(network, last)
	if blockCount > 2 {
		// 剔除网络地址与广播地址（与旧 ParseCIDR 的 ips[1:len-1] 一致；
		// /31 恰 2 个地址不进此分支，保留两端，见函数注释）
		first, _ := addIPOffset(network, 1)
		usableLast, _ := addIPOffset(network, blockCount-2)
		return ipSpan{first: first, last: usableLast, count: blockCount - 2}, nil
	}
	return ipSpan{first: network, last: last, count: blockCount}, nil
}

// ipCount 计算闭区间 [first, last] 内的地址数量。
// 超出 uint64 表示范围时封顶为 math.MaxUint64（仅可能出现在超大 IPv6 段，
// 封顶只影响抽样步长的精度，不影响正确性）。
func ipCount(first, last net.IP) uint64 {
	f := new(big.Int).SetBytes(first.To16())
	l := new(big.Int).SetBytes(last.To16())
	n := new(big.Int).Sub(l, f)
	n.Add(n, big.NewInt(1))
	if !n.IsUint64() {
		return math.MaxUint64
	}
	return n.Uint64()
}

// addIPOffset 返回 ip+offset 的副本；若结果溢出 ip 的位宽则返回 ok=false。
func addIPOffset(ip net.IP, offset uint64) (net.IP, bool) {
	out := make(net.IP, len(ip))
	copy(out, ip)
	carry := offset
	for j := len(out) - 1; j >= 0 && carry > 0; j-- {
		v := uint64(out[j]) + carry
		out[j] = byte(v)
		carry = v >> 8
	}
	return out, carry == 0
}

// randomUint64Below 返回 [0, n) 内的均匀随机数（n ≥ 1），用拒绝采样消除取模偏差。
func randomUint64Below(n uint64) uint64 {
	if n <= 1 {
		return 0
	}
	limit := math.MaxUint64 - math.MaxUint64%n // ≤ MaxUint64 的最大 n 倍数
	for {
		v := rand.Uint64()
		if v < limit {
			return v % n
		}
	}
}

// expandSpan 将 [first, last] 区间展开为 IP 字符串列表。
// 仅用于小区间（数量不超过抽样目标）；大段禁止调用——
// 那会物化上千万个 IP 字符串（数百 MB 内存 + 长时间 GC 停顿）。
func expandSpan(span ipSpan) []string {
	ips := make([]string, 0, min(span.count, 1<<16))
	for i := uint64(0); i < span.count; i++ {
		ip, ok := addIPOffset(span.first, i)
		if !ok {
			break // 理论不可达：i < count 保证不越过 last
		}
		ips = append(ips, ip.String())
	}
	return ips
}

// filterBlacklist 从 ips 中剔除黑名单中的 IP。
func filterBlacklist(ips []string, blacklist map[string]struct{}) []string {
	if len(blacklist) == 0 {
		return ips
	}
	var filtered []string
	for _, ip := range ips {
		if _, found := blacklist[ip]; !found {
			filtered = append(filtered, ip)
		}
	}
	return filtered
}

// blacklistRetries 是大段抽样时单个桶内命中黑名单地址后的最大重试次数。
const blacklistRetries = 5

// sampleRange 在 span 区间内按随机步长抽取至多 target 个 IP。
// 与旧 pickSamples 的随机步长语义一致（步长 = count/target，每个步长桶内
// 随机取一点，总数为 ceil(count/step)，可能略多于 target），但全程 O(target)：
// 大段（如 /8）不再物化上千万个 IP 字符串。
// 黑名单地址在桶内重试规避；重试耗尽则放弃该桶（宁缺毋滥，绝不放回黑名单 IP）。
func sampleRange(span ipSpan, target int, blacklist map[string]struct{}) []string {
	if span.count == 0 || target <= 0 {
		return nil
	}
	step := span.count / uint64(target)
	if step < 1 {
		step = 1
	}

	var sampled []string
	for off := uint64(0); off < span.count; {
		end := off + step
		if end <= off || end > span.count { // end <= off：uint64 溢出；end > count：末桶不足一步
			end = span.count
		}

		bucket := end - off
		for retry := 0; retry < blacklistRetries; retry++ {
			pick := off
			if bucket > 1 {
				pick = off + randomUint64Below(bucket)
			}
			ip, ok := addIPOffset(span.first, pick)
			if !ok {
				break // 理论不可达：pick < count 保证不越过 last
			}
			addr := ip.String()
			if _, blocked := blacklist[addr]; blocked {
				continue
			}
			sampled = append(sampled, addr)
			break
		}

		next := off + step
		if next <= off {
			break // uint64 溢出保护：仅封顶的超大 IPv6 区间可能触发
		}
		off = next
	}
	return sampled
}
