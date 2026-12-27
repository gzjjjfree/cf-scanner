# Cloudflare SpeedTest & V2Ray Optimizer

一个基于 Go 语言开发的 Cloudflare 优选 IP 扫描工具。

# cf-scanner

![Build Status](https://img.shields.io/github/actions/workflow/status/gzjjjfree/cf-scanner/release-all.yml?branch=main&style=flat-square)

![Latest Release](https://img.shields.io/github/v/release/gzjjjfree/cf-scanner?style=flat-square&color=blue)

![License](https://img.shields.io/github/license/gzjjjfree/cf-scanner?style=flat-square)

![Downloads](https://img.shields.io/github/downloads/gzjjjfree/cf-scanner/total?style=flat-square&color=orange)

## ✨ 特性
- **多阶段扫描**：支持 IP 段各段随机抽样，兼顾效率与覆盖面。
- **自动适配**：直接输出 `result.json` 供 V2Ray 客户端加载 IP 池。
- **实时反馈**：带动态旋转图标的进度条，展示详细测速耗时。
- **测速效果**：不测试丢包率，注重延迟与下载速度，实测效果显著。

> ⚠️ **流量消耗提示**：深度测速阶段会对扫描阶段保留的全部达标 IP（连通且延迟达标）逐个下载采样（凑满 `--out-num` 个合格 IP 即提前退出，默认 10 个），每个 IP 最多采样 10MB。网络状况良好时一次完整扫描约消耗 100MB 下行流量；达标 IP 不足时会测完全部候选，流量相应增加，请留意带宽用量。

# 📖 使用指南 (Usage Guide)

本工具旨在帮助用户在海量的 Cloudflare IP 中精准筛选出适合本地网络环境的优质节点。

---

### 1. 准备工作在运行程序前，请确保当前目录下存在一个 ip.txt 文件。
* **格式**：每行一个 CIDR 格式的 IP 段（例如 104.16.0.0/12）或单个 IP 地址；同时支持 IPv6 网段（例如 2400:cb00::/32）与单个 IPv6 地址。
* **推荐**：您可以从 [Cloudflare 官方 IPv4 地址列表](https://www.cloudflare.com/ips-v4) 获取最新的网段。
* **自动下载**：首次运行且当前目录缺少 ip.txt 时，会自动下载上述 Cloudflare IPv4 列表。
* **IPv6 扫描**：使用 `--ipv6-file <path>` 可追加一个 IPv6 地址列表文件（文件缺失时自动下载 [Cloudflare 官方 IPv6 列表](https://www.cloudflare.com/ips-v6)），与 IPv4 列表合并扫描；可用 `--ipv6-list-sha256 <sha256>` 固定自动下载内容的校验和。
* **可选校验和**：Cloudflare 未发布官方校验和，自动下载默认不校验（日志会打印实际 SHA256）。如需防篡改，可先运行一次获取摘要，再用 `--ip-list-sha256 <sha256>` 固定（支持 `sha256:` 前缀）；摘要不匹配时会丢弃新下载并中止扫描，不会写入/覆盖 ip.txt。仅在自动下载时生效，已有 ip.txt 不受影响。
 
### 2. 常用运行命令

您可以根据需求调整扫描强度：

* **标准扫描**（推荐，用于日常优选，默认测试 Cloudflare 官方网站）：
  ```bash
  ./cf-scanner -r
  ```
  注意：必须带 `-r`（即 `--run`）参数才会启动扫描；不带参数运行只会打印帮助信息。

* **命令行参数扫描**
* 请运行 -h 查看具体用法
  ```bash
  ./cf-scanner -h
  ```

* **result.json 用法**
* 配合 cloudflare-vless-worker/worker.js 及 v5-result 使用 
* 具体用法查看上两个项目
* **v5-result 下载与校验**：`--downloadv5` 下载 v5-result 可执行文件时，默认向 GitHub API 获取官方 SHA256 并强制校验，API 不可达则拒绝下载（fail-closed）；也可用 `--v5-sha256 <sha256>` 显式固定摘要。注意：API 摘要与 release 资产同源于 GitHub 仓库，可防传输篡改；若要防仓库本身被入侵，请人工核对后用 `--v5-sha256` 固定摘要。