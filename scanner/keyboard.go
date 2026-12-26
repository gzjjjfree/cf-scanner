package scanner

import (
	"context"
	"fmt"

	"github.com/eiannone/keyboard"
)

// ListenForStopKey 监听键盘输入，支持 Esc 优雅取消和上下文 cancellation。
//
// 通过 context cancellation 协调退出流程，确保 keyboard.Close() 始终执行，
// 避免 Linux 终端保持原始模式（非回显状态）。
func ListenForStopKey(ctx context.Context, cancel context.CancelFunc, done chan struct{}) {
	events, err := keyboard.GetKeys(10)
	if err != nil {
		fmt.Println("无法初始化键盘监听:", err)
		close(done)
		return
	}
	// guarantee keyboard.Close() is always called, ensuring terminal is restored
	defer keyboard.Close()
	defer close(done)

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
						// 未识别的转义序列（如 Alt+组合键）：忽略，避免误停止
						continue
					}
					// 键盘读取失败：停止扫描，否则用户将无法再用 Esc 停止。
					select {
					case <-ctx.Done():
					default:
						cancel()
					}
					return
				}
				if ev.Key == keyboard.KeyEsc {
					StatusMutex.Lock()
					Status.WaitStop = true
					StatusMutex.Unlock()
					cancel()
					return
				}
			}
		}
	}()

	fmt.Println("\n[操作提示] 按 [Esc] 键可优雅停止扫描并保存当前结果，按 [Ctrl+C] 也可优雅退出。")

	// 等待扫描结束（ctx取消或Esc按键）。读协程通过 close(stopped) 通知退出，
	// 再由主协程等待 goroutine 完全结束，确保 keyboard.Close() 已执行。
	select {
	case <-ctx.Done():
	case <-stopped:
	}
	// wait for goroutine to fully exit
	<-stopped
}
