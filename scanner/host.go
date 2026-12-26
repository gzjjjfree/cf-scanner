package scanner

import (
	"fmt"
	"net/url"
	"strings"
)

// withScheme 为无协议前缀的 domain 补 https:// 前缀（无 IPv6 字面量需加方括号），
// 已带 "://" 的原样返回。parseHostURL 与 sniPort 共用此逻辑。
func withScheme(domain string) string {
	if strings.Contains(domain, "://") {
		return domain
	}
	hostPart := domain
	if i := strings.IndexAny(hostPart, "/?#"); i != -1 {
		hostPart = hostPart[:i]
	}
	switch {
	case strings.HasPrefix(hostPart, "["):
		// 已是方括号 IPv6 字面量，补 scheme 即可
		return "https://" + domain
	case strings.Count(hostPart, ":") > 1:
		// 无方括号的 IPv6 字面量
		return "https://[" + hostPart + "]" + domain[len(hostPart):]
	default:
		return "https://" + domain
	}
}

// parseHostURL 把 domain 解析为 https URL 与不含端口的主机名。
//
// domain 可能带 http(s) 协议前缀或不带；无 scheme 时补 https://。
// 扫描与测速都强制连接 443 端口，URL 与 TLS SNI 应使用不含端口的主机名，
// 否则带端口的域名会导致 SNI 校验失败或 Host 头端口不一致。
func parseHostURL(domain string) (u *url.URL, host string, err error) {
	u, err = url.Parse(withScheme(domain))
	if err != nil {
		return nil, "", fmt.Errorf("解析域名 %q 失败: %w", domain, err)
	}
	host = u.Hostname() // 不含端口，IPv6 去掉方括号
	if host == "" {
		return nil, "", fmt.Errorf("域名 %q 缺少主机", domain)
	}

	// 去掉端口（连接始终使用 443），保留 path/query，生成合法 URL。
	u.Scheme = "https"
	if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	return u, host, nil
}

// extractHost 只提取不含端口的主机名，用于 TLS SNI 等场景。
func extractHost(domain string) (string, error) {
	_, host, err := parseHostURL(domain)
	if err != nil {
		return "", err
	}
	return host, nil
}

// sniPort 返回 domain 中显式指定的端口（未指定时返回空串）。
// 扫描与测速强制连接 443 端口，Check() 用它对非 443 端口打印告警，
// 避免用户指定的端口被静默丢弃。解析失败时返回空串（Check() 已先行
// 校验过地址合法性，此处仅做尽力提取）。
func sniPort(domain string) string {
	u, err := url.Parse(withScheme(domain))
	if err != nil {
		return ""
	}
	return u.Port()
}
