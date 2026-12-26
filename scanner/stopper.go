package scanner

import "sync"

// Stopper 协调"用户请求停止"信号（如按 Esc 键）：
// 键盘监听协程在 Esc 时调用 Stop() 置位，主流程在阶段边界调用 Take()
// 读取并复位。内部互斥锁保证两个协程间的并发安全。
//
// 取代早期的包级全局 Status/StatusMutex：停止状态归调用方所有
// （每次扫描/WS 检测各自创建一个 Stopper），避免跨调用的状态残留，
// 生命周期显式可见，也不再需要调用方记得"读取后手动复位"。
type Stopper struct {
	mu      sync.Mutex
	stopped bool
}

// NewStopper 创建未停止状态的 Stopper。
func NewStopper() *Stopper { return &Stopper{} }

// Stop 置位停止标志（键盘监听协程在 Esc 时调用）。
func (s *Stopper) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
}

// Take 原子地读取并复位停止标志，返回是否曾请求停止。
// 主流程在阶段边界调用：读+复位一步完成，避免"读取后再单独复位"
// 的两步操作在并发下出错，也避免忘记复位导致下次扫描误判。
func (s *Stopper) Take() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	stopped := s.stopped
	s.stopped = false
	return stopped
}
