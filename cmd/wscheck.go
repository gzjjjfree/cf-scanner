package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/gzjjjfree/cf-scanner/v2/scanner"
)

// runWSCheck 检测已有结果文件中 WS 连接的可用性。
// ctx 是取消源：Ctrl+C 或 Esc 取消后 CheckWSConnections 立即停止检测，
// 进程不再空转跑完剩余 IP。cancel 传给键盘监听协程（与 runScan 相同的
// 退出顺序约定：先 cancel() 再等 <-keyDone，避免正常完成时闭环死锁）。
// 中断时已确认的不可用 IP 仍按黑名单配置写入（若启用），未检测的 IP
// 被忽略，不得被误判为失效。
func runWSCheck(ctx context.Context, cancel context.CancelFunc, conf scanner.ScanConfig) {
	// Esc 键盘监听与 runScan 相同的生命周期：runWSCheck 返回前等待监听
	// 协程完全退出（keyboard.Close() 已执行），避免终端残留原始模式。
	// WS 检测分支不读取停止标志（中断语义完全由 ctx 取消承载），
	// 但监听器签名要求传入 Stopper，创建一个即用即弃。
	keyDone := make(chan struct{})
	go listenForStopKey(ctx, cancel, keyDone, wsHint, scanner.NewStopper())
	defer func() {
		cancel()  // 先取消 ctx，解除 ListenForStopKey 的阻塞
		<-keyDone // 再等待监听协程完全退出
	}()

	fmt.Println("正在检测 WS 连接可用性...")

	// 文件路径从用户输出配置派生，避免 -o/-p 自定义后仍读取默认文件导致结果错位：
	//   okPath   ← conf.JsonPath（okresult 类文件，默认 scanner.DefaultJsonPath）
	//   resultPath ← conf.OutPrefix + ".json"（扫描结果文件，默认 scanner.DefaultOutPrefix + ".json"）
	err := conf.CheckWSConnections(ctx, conf.SniDomain, conf.JsonPath, conf.OutPrefix+".json", cliLogger)

	switch {
	case err == nil:
		fmt.Printf("WS 连接检测完成！\n")
	case errors.Is(err, context.Canceled):
		// Ctrl+C/Esc 中断路径：CheckWSConnections 已汇总已确认的部分
		// （不可用 → 黑名单，若启用），未检测的 IP 被忽略。
		fmt.Println("WS 检测已中断，未检测的 IP 已忽略。")
	default:
		printErr("检测过程中发生错误: %v\n", err)
	}
}
