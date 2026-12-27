package utils

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gzjjjfree/cf-scanner/v2/internal/notwork"
	"github.com/gzjjjfree/cf-scanner/v2/internal/types"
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
// 文件不存在或读取失败（权限等）时，自动下载 Cloudflare 官方 IPv4 列表
// （IPv4ListURL）覆盖到该路径后重新读取。
// 自动下载且 expectedSHA256 为空（fail-open 默认）时，会输出"未校验"醒目告警。
// testCount 为每段抽样目标：内部钳制到 [1, 5000]（≤0 回退默认 500，
// >5000 钳制为 5000 并告警），直接调用方传超大值也不会物化大段。
// blacklistPath 为黑名单文件路径（--blacklist-path）：非空时读取并过滤其中的
// 失效 IP；空串（默认）时黑名单功能关闭——不读取、不过滤、损坏文件也不中止。
// error 非 nil 表示读取/下载/黑名单等基础性失败（原因已通过 logger 输出），
// 此时返回 nil/0；error 为 nil 且返回 0 个 IP 表示文件本身没有可扫描条目
// （为空/条目全部无效/全部被黑名单过滤），调用方可据此区分两类消息。
func ParseIP(ctx context.Context, ipFile string, testCount int, expectedSHA256 string, blacklistPath string, l types.Logger) ([][]string, int, error) {
	return parseIP(ctx, ipFile, testCount, expectedSHA256, IPv4ListURL, blacklistPath, "ip-list-sha256", l)
}

// ParseIP6 读取 IPv6 地址列表文件；文件不存在或读取失败（权限等）时，
// 自动下载 Cloudflare 官方 IPv6 列表（IPv6ListURL）覆盖到该路径后重新读取。
// 自动下载且 expectedSHA256 为空（fail-open 默认）时，会输出"未校验"醒目告警。
// 条目支持 IPv6 CIDR、单个 IPv6 地址及 JSON 格式，语义与 ParseIP 一致
// （含 testCount 钳制与 blacklistPath 黑名单开关语义）。
func ParseIP6(ctx context.Context, ipFile string, testCount int, expectedSHA256 string, blacklistPath string, l types.Logger) ([][]string, int, error) {
	return parseIP(ctx, ipFile, testCount, expectedSHA256, IPv6ListURL, blacklistPath, "ipv6-list-sha256", l)
}

// shaFlag 是对应的 CLI 摘要 flag 名（ip-list-sha256 / ipv6-list-sha256），
// 仅用于"未校验"醒目提示中告知用户可固定的选项。
func parseIP(ctx context.Context, ipFile string, testCount int, expectedSHA256, downloadURL, blacklistPath, shaFlag string, l types.Logger) ([][]string, int, error) {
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

	// 读取并解析 IP 段文件：文件不存在或读取失败（权限等）时，自动下载
	// 官方列表覆盖到该路径后重新读取（downloadToFile 经临时文件 + 原子
	// rename 覆盖，不会留下半截文件）。
	cidrList, isJSONInput, err := ReadLines(ipFile)
	if err != nil {
		if os.IsNotExist(err) {
			l.WriteLog(fmt.Sprintf("读取 IP 文件出错, 正下载 IP 文件重新读取......！\n目标路径: %s\n", ipFile))
		} else {
			// 文件存在但无法读取（权限、路径不是文件等）：同样自动下载官方
			// 列表覆盖该路径后重试，而非直接中止——用户指定的文件可能只是
			// 临时不可读（权限/挂载问题），官方列表兜底可让扫描继续。
			l.WriteLog(fmt.Sprintf("读取 IP 文件出错: %v\n无法读取该文件，正下载官方 IP 列表覆盖后重新读取......！\n目标路径: %s\n", err, ipFile))
		}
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
				l.WriteLog(fmt.Sprintf("IP 文件 SHA256 校验失败，已丢弃新下载且未写入 %s：%v\n请确认 --%s 是否正确；如 Cloudflare 已更新列表，请先自行下载并确认内容后再设置新的摘要\n", ipFile, derr, shaFlag))
			} else {
				l.WriteLog(fmt.Sprintf("无法下载 IP 文件: %v\n请多尝试几次或自行下载: %s\n目标路径: %s", derr, downloadURL, ipFile))
			}
			return nil, 0, fmt.Errorf("无法下载 IP 文件: %w", derr)
		}
		if wantDigest == "" {
			// fail-open 默认（未固定摘要）下的醒目提示：自动下载的列表未经
			// 完整性校验直接用于扫描，结果文件可能流入用户的代理配置。
			// 与 v5 可执行文件的 fail-closed 不对称，此处以显式告警弥合信息差。
			l.WriteLog(fmt.Sprintf("\n⚠️⚠️ 警告：IP 列表 %s 为自动下载，未进行 SHA256 完整性校验（未提供 --%s）。\n    未经校验的列表内容将直接用于扫描，扫描结果可能写入代理配置；如需固定校验，请提供官方摘要（--%s <sha256>）后重试。\n\n", ipFile, shaFlag, shaFlag))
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

// maxSampleTarget 是 buildIPGroups 对 testCount 的抽样上限兜底，与
// ScanConfig.Check() 的 TestNum 上限一致：CLI 入口经 Check() 保证
// testCount ∈ [1, 5000]，但 ParseIP/ParseIP6/buildIPGroups 是导出 API，
// 直接调用方可能传超大值——钳制到上限并告警，防止 expandSpan 以过大
// target 物化大段（如 /8 配 target=10^7 会物化上千万个 IP）。
const maxSampleTarget = 5000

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

	// 上限兜底：CLI 入口经 ScanConfig.Check() 保证 testCount ∈ [1, 5000]，
	// 但本函数是导出 API（ParseIP/ParseIP6）的内部实现，直接调用方可能传
	// 超大值——钳制到 maxSampleTarget 并告警，防止 expandSpan 以过大 target
	// 物化大段（如 /8 配 target=10^7 会物化上千万个 IP，OOM）。
	if testCount > maxSampleTarget {
		l.WriteLog(fmt.Sprintf("抽样数 %d 超过上限 %d，已钳制为 %d\n", testCount, maxSampleTarget, maxSampleTarget))
		testCount = maxSampleTarget
	}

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
		if span.count.Cmp(big.NewInt(int64(target))) <= 0 {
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

// maxIPListFileSize 是 IP 输入文件的大小上限（1 MB）。ReadLines 需要把整个
// 文件读入内存再解析（原始字节 + 字符串转换 + 行切片，存在多份全量内存
// 占用）；Cloudflare 官方列表仅数百字节，用户自定义列表通常远小于 1 MB——
// 超限说明文件异常，直接拒绝并提示拆分，防止超大文件耗尽内存。
const maxIPListFileSize = 1 << 20 // 1 MB

// readLines 从文件中读取所有行。文件大小受 maxIPListFileSize（1 MB）限制：
// 用 LimitReader 封顶读取量（多读 1 字节用于判定超限），即使文件在打开后
// 增长也不会造成无界内存占用。
func ReadLines(path string) ([]string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	content, err := io.ReadAll(io.LimitReader(f, maxIPListFileSize+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(content)) > maxIPListFileSize {
		return nil, false, fmt.Errorf("IP 文件 %s 超过大小上限 %d 字节（1 MB），请拆分文件或减少条目", path, maxIPListFileSize)
	}

	trimmed := strings.TrimSpace(string(content))
	isJSON := strings.HasPrefix(trimmed, "[")
	var ips []string

	// 以 { 开头：疑似手工编辑的 JSON 对象格式（如 {"address": ...}）。
	// 若落入逐行文本解析，每一行都会报"格式无效"，错误信息不指向真正原因；
	// 此处直接给出明确错误，指向"仅支持 JSON 数组"。
	if strings.HasPrefix(trimmed, "{") {
		return nil, false, fmt.Errorf("文件以 \"{\" 开头，疑似 JSON 对象格式，仅支持 JSON 数组（如 [{\"address\": \"1.2.3.4\"}]），请检查文件内容")
	}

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

// maxParseCIDRExpansion 是 ParseCIDR 允许物化的最大地址数（65536 个 IP
// 字符串约几 MB，内存可控）；超过该阈值的网段必须走区间化抽样，
// 防止未来调用方误用导出 API 物化 /8 这类大段导致 OOM。
const maxParseCIDRExpansion = 65536

// ParseCIDR 将网段（如 1.1.1.0/24）解析为具体的 IP 列表。
// 注意：该函数会物化整个网段，仅适用于小段；扫描主路径（buildIPGroups）
// 已改为区间化抽样（parseIPSpan + sampleRange），不再调用它，
// 避免 /8 这类大段全量展开（上千万个 IP 字符串，数百 MB 内存 + 长时间 GC 停顿）。
// 数量守卫：网段可用地址数超过 maxParseCIDRExpansion 时返回错误而非物化。
//
// Deprecated: 该导出 API 会全量物化网段，仅保留给既有调用方兼容使用；
// 新代码应对网段做区间化抽样（parseIPSpan + sampleRange 模式），
// 大段一律不得调用本函数。
func ParseCIDR(cidr string) ([]string, error) {
	span, err := parseIPSpan(cidr)
	if err != nil {
		return nil, err
	}
	if span.count.Cmp(big.NewInt(maxParseCIDRExpansion)) > 0 {
		return nil, fmt.Errorf("网段 %s 可用地址数 %s 超过物化上限 %d：大段必须走区间化抽样（parseIPSpan + sampleRange），不得全量展开", cidr, span.count, maxParseCIDRExpansion)
	}
	return expandSpan(span), nil
}

// ipSpan 表示一个条目（单个 IP 或 CIDR 网段）剔除网络地址与广播地址后的
// 可用 IP 区间 [first, last]（闭区间）。
// count 用 big.Int 精确表示：IPv6 /32 这类网段的地址数可达 2^96，
// 远超 uint64 表示范围——若封顶为 MaxUint64，抽样将只覆盖网段开头
// 约一个 /64 的范围（见 sampleRange 的 big.Int 偏移实现）。
type ipSpan struct {
	first net.IP
	last  net.IP
	count *big.Int // 区间内地址数量（精确值，不封顶）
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
		return ipSpan{first: ip, last: ip, count: big.NewInt(1)}, nil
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
	two := big.NewInt(2)
	if blockCount.Cmp(two) > 0 {
		// 剔除网络地址与广播地址（与旧 ParseCIDR 的 ips[1:len-1] 一致；
		// /31 恰 2 个地址不进此分支，保留两端，见函数注释）
		first, _ := addIPBigOffset(network, big.NewInt(1))
		usableLast, _ := addIPBigOffset(network, new(big.Int).Sub(blockCount, two))
		return ipSpan{first: first, last: usableLast, count: new(big.Int).Sub(blockCount, two)}, nil
	}
	return ipSpan{first: network, last: last, count: blockCount}, nil
}

// ipCount 计算闭区间 [first, last] 内的地址数量（big.Int 精确值，
// 不封顶——IPv6 /32 这类网段的地址数可达 2^96，远超 uint64）。
func ipCount(first, last net.IP) *big.Int {
	f := new(big.Int).SetBytes(first.To16())
	l := new(big.Int).SetBytes(last.To16())
	n := new(big.Int).Sub(l, f)
	return n.Add(n, big.NewInt(1))
}

// addIPBigOffset 返回 ip+offset 的副本；若结果溢出 ip 的位宽则返回 ok=false。
// offset 用 big.Int 表示，支持超大 IPv6 网段（偏移可达 2^96 级别）。
// 注意用 ip 原始字节（4 字节 IPv4 或 16 字节 IPv6）计算数值，
// 不能用 To16()——IPv4 CIDR 的 network 是 4 字节形式，To16() 会展开成
// IPv4-mapped 的 16 字节（数值含 ::ffff: 前缀），与 len(ip)*8 的位宽校验不匹配。
func addIPBigOffset(ip net.IP, offset *big.Int) (net.IP, bool) {
	v := new(big.Int).SetBytes(ip)
	v.Add(v, offset)
	if v.BitLen() > len(ip)*8 {
		return nil, false
	}
	out := make(net.IP, len(ip))
	v.FillBytes(out)
	return out, true
}

// randomBigBelow 返回 [0, n) 内的均匀随机数（n ≥ 1），用拒绝采样消除取模偏差。
// 支持 big.Int 量级的 n（IPv6 /32 网段的桶宽可达 2^96 级别，uint64 无法表示）。
func randomBigBelow(n *big.Int) *big.Int {
	one := big.NewInt(1)
	if n.Cmp(one) <= 0 {
		return new(big.Int)
	}
	// byteLen 字节能表示的最大值 2^(byteLen*8)；拒绝 ≥ limit 的样本，
	// 使 [0, limit) 内每个值等概率映射到 [0, n)。
	byteLen := (n.BitLen() + 7) / 8
	pow := new(big.Int).Lsh(one, uint(byteLen*8))
	limit := pow.Sub(pow, new(big.Int).Mod(pow, n))
	for {
		// 用 rand.Uint64() 分块填充 byteLen 字节的随机值：每块取高 8k 位，
		// 从最高位块向低位块拼接（总位宽 = 8*byteLen）。
		// 注意移位量是 8*k 而非 64——否则末块会把值撑到 64+8*(k-1)+… 位以上，
		// 远超 pow，导致拒绝采样永不接受（死循环）。
		v := new(big.Int)
		for i := byteLen; i > 0; {
			k := min(8, i)
			i -= k
			v.Lsh(v, uint(8*k))
			v.Or(v, new(big.Int).SetUint64(rand.Uint64()>>uint(64-8*k)))
		}
		if v.Cmp(limit) < 0 {
			return v.Mod(v, n)
		}
	}
}

// expandSpan 将 [first, last] 区间展开为 IP 字符串列表。
// 仅用于小区间（数量不超过抽样目标）；大段禁止调用——
// 那会物化上千万个 IP 字符串（数百 MB 内存 + 长时间 GC 停顿）。
func expandSpan(span ipSpan) []string {
	if span.count.Sign() <= 0 {
		return nil
	}
	// 调用方保证 count ≤ 抽样目标（≤ 5000）或 ≤ maxParseCIDRExpansion（65536），
	// 容量预分配取两者较小值即可；偏移用 big.Int 计算，避免超大段溢出。
	capHint := int64(1 << 16)
	if span.count.IsInt64() && span.count.Int64() < capHint {
		capHint = span.count.Int64()
	}
	ips := make([]string, 0, capHint)
	one := big.NewInt(1)
	off := new(big.Int)
	for off.Cmp(span.count) < 0 {
		ip, ok := addIPBigOffset(span.first, off)
		if !ok {
			break // 理论不可达：off < count 保证不越过 last
		}
		ips = append(ips, ip.String())
		off.Add(off, one)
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
// 偏移与步长全程用 big.Int 计算：IPv6 /32 这类网段地址数达 2^96，
// uint64 偏移只能覆盖网段开头约一个 /64 的范围，big.Int 偏移保证
// 抽样均匀覆盖整个网段。
// 黑名单地址在桶内重试规避；重试耗尽则放弃该桶（宁缺毋滥，绝不放回黑名单 IP）。
func sampleRange(span ipSpan, target int, blacklist map[string]struct{}) []string {
	if span.count.Sign() <= 0 || target <= 0 {
		return nil
	}
	step := new(big.Int).Div(span.count, big.NewInt(int64(target)))
	one := big.NewInt(1)
	if step.Cmp(one) < 0 {
		step = one
	}

	var sampled []string
	off := new(big.Int)
	for off.Cmp(span.count) < 0 {
		end := new(big.Int).Add(off, step)
		if end.Cmp(span.count) > 0 { // 末桶不足一步
			end.Set(span.count)
		}

		bucket := new(big.Int).Sub(end, off)
		for retry := 0; retry < blacklistRetries; retry++ {
			pick := new(big.Int).Set(off)
			if bucket.Cmp(one) > 0 {
				pick.Add(off, randomBigBelow(bucket))
			}
			ip, ok := addIPBigOffset(span.first, pick)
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

		off.Add(off, step)
	}
	return sampled
}
