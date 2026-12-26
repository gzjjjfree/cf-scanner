# AGENTS.md

This file provides guidance to agents when working with code in this repository.

## Stack
Go 1.25.5, module `github.com/gzjjjfree/cf-scanner`. CLI via cobra; GUI variant in `wails/` (Wails v2).

## Commands
- CLI build: `go build -ldflags "-s -w -X 'github.com/gzjjjfree/cf-scanner/cmd.Version=<tag>'" -o cf-scanner .`
- Run: `./cf-scanner --run` (needs `ip.txt` in cwd)
- Wails build: `cd wails && npm install && npm run build && wails build` (requires wails CLI + GTK/webkit on Linux)
- Tests live next to the code (`*_test.go`); no lint config. Verify with `go vet ./... && go test -race ./...`.

## Architecture
- `main.go` → `cmd/root.go` (cobra) → `scanner/` (engine/pool/models/keyboard) → `utils/` (file/ip).
- `scanner.Conf`, `scanner.Status`, `scanner.StatusMutex`, `scanner.CancelScan` are package-level globals shared across CLI/Wails — do not refactor into structs without updating all entry points.
- `scanner.Logger` interface (`WriteLog`/`GetTheme`/`GetColorCodes`) is implemented per-frontend (rootLogger, WailsLogger, UtilsLogger).
- `cmd.Version` is injected at build time via `-X` ldflags; default `"dev-build"`.

## Gotchas
- 严禁使用镜像源安装软件包或依赖（如 pip 清华源/阿里源、npm 第三方镜像、非官方 Go 模块代理等）；安装必须使用官方源（pypi.org、npmjs.com、proxy.golang.org 等）。
- `wails/frontend/dist` is embedded via `go:embed`; must run `npm run build` before `wails build`.
- `ip.txt` is gitignored and required at runtime; `result.json`/`okresult.json` are outputs.
- `parseIPSpan`/`ParseCIDR` strip network/broadcast addresses; large CIDRs are sampled directly on the numeric range via `sampleRange` (random step, O(testCount) memory) instead of full expansion — never call `expandSpan`/`ParseCIDR` on big blocks.
- `ScanConfig.Check()` silently clamps invalid values to defaults rather than erroring.
- `main.go` on Windows re-launches itself via `cmd /K` when run with no args.
