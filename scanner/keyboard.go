package scanner

import (
	"context"
	"fmt"
	"os"

	"github.com/eiannone/keyboard"
)

// ListenForStopKey 监听键盘输入，支持 Esc 优雅取消和上下文 cancellation。
// hint 是打印给用户的操作提示语（按分支定制语义：扫描分支说明"保存速度
// 正常的节点结果"，WS 检测分支说明"中断检测"），空串时不打印提示。
// stopper 是本次扫描/检测的停止信号协调器：按 Esc 时 Stop() 置位，
// 由调用方在阶段边界 Take() 读取（见 stopper.go）。
//
// 通过 context cancellation 协调退出流程，确保 keyboard.Close() 始终执行，
// 避免 Linux 终端保持原始模式（非回显状态）。
func ListenForStopKey(ctx context.Context, cancel context.CancelFunc, done chan struct{}, hint string, stopper *Stopper) {
	// 边界情况：信号（SIGINT/SIGTERM/SIGHUP）可能在键盘初始化之前到达，
	// 此时 ctx 已被取消。若仍调用 GetKeys 会不必要地启用原始模式，
	// 产生一个短暂的"打字不回显"窗口。提前检查 ctx 状态，跳过初始化。
	if ctx.Err() != nil {
		close(done)
		return
	}

	events, err := keyboard.GetKeys(10)
	if err != nil {
		// 错误信息写 stderr，与 CLI 约定一致（stdout 承载正常输出）
		fmt.Fprintln(os.Stderr, "无法初始化键盘监听:", err)
		// 边界情况：initConsole 可能在设置原始模式后、完全初始化前失败，
		// 此时终端已处于原始模式。尝试调用 Close() 恢复（若库内部未启动
		// 则 Close 为 no-op，不会报错），确保终端状态一致。
		_ = keyboard.Close()
		close(done)
		return
	}
	// defer 为 LIFO：keyboard.Close() 必须先于 close(done) 执行，
	// 调用方 <-keyDone 返回时终端才已恢复非原始模式；若顺序颠倒，
	// 主流程可能在 Close() 完成前退出进程，终端残留原始模式（打字不回显）。
	defer close(done)
	defer keyboard.Close()

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-events:
				if ev.Err != nil {
					if ev.Key == keyboard.KeyEsc {
						// 以 ESC 开头但未识别的转义序列：忽略，避免误停止
						continue
					}
					// 键盘读取失败：停止扫描，否则用户将无法再用 Esc 停止。
					//
					// 有意取舍（刻意保留，勿改）：终端瞬时故障（如 SSH 抖动、
					// 终端模式异常）产生的读取错误同样会 cancel() 整个扫描上下文，
					// 导致长时间扫描被意外中断。权衡在于：键盘监听失效后用户
					// 无法再用 Esc 优雅停止，若继续扫描将只能靠杀进程中断，
					// 结果可能无法保存。因此宁可中断扫描也不让扫描失控运行。
					select {
					case <-ctx.Done():
					default:
						cancel()
					}
					return
				}
				// 真实 Esc 的 Rune == 0；Alt+组合键同样产生 KeyEsc，
				// 但 Rune 非零（按下的 Alt 组合字符，见库的 parse_escape_sequence），
				// 必须区分——否则扫描中按 Alt+任意键会误触发停止。
				if ev.Key == keyboard.KeyEsc && ev.Rune == 0 {
					stopper.Stop()
					cancel()
					return
				}
			}
		}
	}()

	if hint != "" {
		fmt.Println("\n[操作提示] " + hint)
	}

	// 等待扫描结束（ctx取消或Esc按键）。读协程通过 close(stopped) 通知退出，
	// 再由主协程等待 goroutine 完全结束，确保 keyboard.Close() 已执行。
	select {
	case <-ctx.Done():
	case <-stopped:
	}
	// wait for goroutine to fully exit
	<-stopped
}
