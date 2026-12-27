# AGENTS.md

This file provides guidance to agents when working with code in this repository.

## Stack
Go 1.25.5, module `github.com/gzjjjfree/cf-scanner/v2`. CLI via cobra (the Wails GUI variant has been removed; CLI only).

## Commands
- CLI build: `go build -ldflags "-s -w -X 'github.com/gzjjjfree/cf-scanner/v2/cmd.Version=<tag>'" -o cf-scanner .`
- Run: `./cf-scanner --run` (needs `ip.txt` in cwd)
- Tests live next to the code (`*_test.go`); no lint config. Verify with `go vet ./... && go test -race ./...`.
- 完成任务（修改 Go 文件）后，收尾必须用 `gofmt -w` 格式化所有修改过的文件（不要只用 `gofmt -l` 检查），确保 `gofmt -l .` 输出为空。

## Architecture
- `main.go` → `cmd/root.go` (cobra) → `scanner/` (engine/pool/models/keyboard) → `utils/` (download/report/ip).
- Esc stop flag is coordinated by `scanner.Stopper` (scanner/stopper.go): the keyboard-listener goroutine calls `Stop()`, cmd calls `Take()` (read+reset atomically) at phase boundaries. Each scan/WS-check branch creates its own `NewStopper()` — there is no package-level `Status`/`StatusMutex` anymore. Scan config is NOT global: cmd binds cobra flags to a package-local `conf scanner.ScanConfig`, `Check()`s it at startup, and passes it by value into `runDownload`/`runWSCheck`/`runScan` and `scanner.RunScanPool`/`RunDeepTest`; there is no `ConfMutex`/`ConfSnapshot`/`UpdateConf`/`CancelScan` anymore.
- `types.Logger` interface (`WriteLog` only) is implemented per-frontend (production: `rootLogger` in cmd; utils has no production logger — tests use their own `testLogger`); shared domain types (`FinalResult`, `Logger`) live in `internal/types` so `utils` never imports `scanner`. Progress-bar UI config is split out of the domain interface: `scanner.ProgressUI` (`GetTheme`/`GetColorCodes`) + combined `scanner.ProgressLogger` (types.Logger + ProgressUI), required only by `RunScanPool`/`RunDeepTest`; `internal/types` no longer imports progressbar.
- `cmd.Version` is injected at build time via `-X` ldflags; default `"dev-build"`.

## Gotchas
- 严禁使用镜像源安装软件包或依赖（如 pip 清华源/阿里源、npm 第三方镜像、非官方 Go 模块代理等）；安装必须使用官方源（pypi.org、npmjs.com、proxy.golang.org 等）。
- `ip.txt` is gitignored and required at runtime; `result.json`/`okresult.json` are outputs.
- `parseIPSpan`/`ParseCIDR` strip network/broadcast addresses; large CIDRs are sampled directly on the numeric range via `sampleRange` (random step, O(testCount) memory) instead of full expansion — never call `expandSpan`/`ParseCIDR` on big blocks (`ParseCIDR` is Deprecated and now errors on blocks exceeding 65536 usable addresses). `buildIPGroups` clamps `testCount` to [1, 5000] internally (≤0 falls back to 500) as a safety net for direct API callers. IPv6 entries (CIDR/single IP) are fully supported; huge v6 blocks cap their count at `math.MaxUint64`.
- IPv6 地址拼接端口必须用 `net.JoinHostPort`（拨号地址，见 `scanner.wsDialAddress`）或方括号包裹主机（URL，见 `scanner.wsURL`）；禁止 `ip+":443"` 字符串拼接（IPv6 会产生 "too many colons" 拨号失败）。黑名单地址读写两侧均经 `notwork.NormalizeAddress` 归一（IPv6 大小写/压缩/前导零形式视为同一地址）。
- `--ipv6-file` 追加 IPv6 列表（缺失时自动下载 Cloudflare ips-v6，可用 `--ipv6-list-sha256` 固定摘要），与 `-f` 的 IPv4 列表合并扫描；`utils.ParseIP`/`ParseIP6` 分别对应 ips-v4/ips-v6 自动下载。
- `ScanConfig.Check()` silently clamps invalid values to defaults rather than erroring.
- `main.go` on Windows re-launches itself via `cmd /K` when run with no args.
