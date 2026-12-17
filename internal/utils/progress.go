package utils

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// ProgressReporter 负责实时进度渲染：
//   - TTY：每 200ms 用 \r 覆盖同一行，形成"实时刷新"的状态条
//   - 非 TTY（管道/重定向）：起始渲染一次，之后每 2s 整行输出一次，避免刷屏
//
// 进度行会按终端宽度自适应：先裁剪「尝试中」目标列表，再兜底截断整行，
// 保证不折行——一旦折行，\r 就只能覆盖最后一行，看起来就是刷屏。
//
// 所有写操作共用一把锁，保证进度行与结果行不会互相穿插打断。
type ProgressReporter struct {
	w        io.Writer
	tty      bool
	interval time.Duration

	mu      sync.Mutex
	drawn   bool
	started bool
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
}

// NewProgressReporter 创建进度渲染器；w 为 nil 时返回 nil（所有方法对 nil 安全）。
func NewProgressReporter(w io.Writer) *ProgressReporter {
	if w == nil {
		return nil
	}
	r := &ProgressReporter{
		w:    w,
		tty:  IsTerminal(w),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	if r.tty {
		r.interval = 200 * time.Millisecond
	} else {
		r.interval = 2 * time.Second
	}
	return r
}

// Start 启动渲染循环，并立即渲染一帧。
//
// snap 接收「整行可用的最大可见列数」（0 表示不限），据此裁剪行内内容。
func (r *ProgressReporter) Start(snap func(maxCols int) string) {
	if r == nil {
		return
	}
	r.started = true
	go func() {
		defer close(r.done)
		ticker := time.NewTicker(r.interval)
		defer ticker.Stop()

		r.render(snap)
		for {
			select {
			case <-r.stop:
				return
			case <-ticker.C:
				r.render(snap)
			}
		}
	}()
}

// StopAndWait 停止渲染循环并擦除进度行（为最终统计让路）。
func (r *ProgressReporter) StopAndWait() {
	if r == nil {
		return
	}
	r.once.Do(func() { close(r.stop) })
	if r.started {
		<-r.done
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clearLocked()
}

// Emit 在清除进度行的状态下执行 fn（用于打印结果），结束后由下一次渲染恢复进度行。
func (r *ProgressReporter) Emit(fn func()) {
	if r == nil {
		fn()
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clearLocked()
	fn()
}

func (r *ProgressReporter) render(snap func(maxCols int) string) {
	cols := r.columns()
	s := snap(cols)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tty {
		// 兜底截断：进度行一旦折行，\r 覆盖就会失效并刷屏
		fmt.Fprintf(r.w, "\r\033[2K%s", TruncateVisible(s, cols))
	} else {
		fmt.Fprintln(r.w, s)
	}
	r.drawn = true
}

// columns 返回进度行可用的最大可见列数。
//
// 取终端宽度减 1，避免正好写满最后一列触发终端的"待折行"状态；
// 非 TTY（管道/重定向）返回 0，表示不做宽度限制。
func (r *ProgressReporter) columns() int {
	if !r.tty {
		return 0
	}
	if w := TerminalWidth(r.w); w > 1 {
		return w - 1
	}
	return 0
}

func (r *ProgressReporter) clearLocked() {
	if r.tty && r.drawn {
		ClearLine(r.w)
		r.drawn = false
	}
}

// HumanRate 把速率压缩成 42、15.2k、3.4M 形式（单位由文案提供）。
func HumanRate(speed float64) string {
	switch {
	case speed >= 1_000_000:
		return fmt.Sprintf("%.1fM", speed/1_000_000)
	case speed >= 1_000:
		return fmt.Sprintf("%.1fk", speed/1_000)
	default:
		return fmt.Sprintf("%.0f", speed)
	}
}

// HumanCount 把数字压缩成 1.2k / 3.4M 形式。
func HumanCount(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}
