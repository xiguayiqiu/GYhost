package hashac

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gyhost/internal/cuda"
	"gyhost/internal/i18n"
	"gyhost/internal/mask"
	"gyhost/internal/utils"
)

// Options 爆破参数。
type Options struct {
	InputPath    string // 哈希文件路径
	WordlistPath string // 密码字典路径；与 Mask 二选一
	Mask         string // 掩码表达式（hashcat 风格，如 ?l?l?d?d）；与 WordlistPath 二选一
	Threads      int    // 并发线程数
	OutputPath   string // 可选，结果输出文件
	Mode         int    // 可选，强制 hashcat 模式号（0 表示自动识别）
	GPU          bool   // 可选，尝试用 GPU (CUDA) 加速；不可用时提示并回退 CPU

	// Progress 实时进度输出目标（通常为 os.Stderr）；nil 表示不显示进度。
	Progress io.Writer

	// OnCrack 每破解出一个目标时回调（工作协程中调用，已与进度行互斥）。
	OnCrack func(Result)

	// OnNotice 运行期提示回调（进度行已擦除）；nil 表示忽略。
	OnNotice func(NoticeLevel, string)
}

// NoticeLevel 运行期提示的级别，决定展示配色。
type NoticeLevel int

// 提示级别。
const (
	// NoticeInfo 信息类提示（蓝色 [*]）。
	NoticeInfo NoticeLevel = iota
	// NoticeOK 成功类提示（绿色 [✓]）。
	NoticeOK
	// NoticeWarn 警告类提示（黄色 [!]）。
	NoticeWarn
)

// Result 一条破解结果。
type Result struct {
	Hash     string // 原始哈希
	Kind     Kind   // 目标类型
	Mode     int    // hashcat 模式号
	Password string // 猜中的明文密码
}

// Skipped 被跳过的目标及原因（原因文案已按当前语言生成）。
type Skipped struct {
	Hash   string
	Reason string
}

// Report 一次爆破的完整报告。
type Report struct {
	Targets     int       // 参与爆破的目标数
	Results     []Result  // 破解结果
	Pending     []string  // 未破解的目标（原始哈希）
	Skipped     []Skipped // 跳过的目标
	Attempts    int64     // 总校验次数
	Duration    time.Duration
	WordlistLen int64  // 读取到的候选数（字典行数或掩码候选数）
	Masked      bool   // 候选来自掩码枚举而非字典文件
	GPU         string // 实际使用的 GPU 设备名；空表示 CPU 爆破
	GPUMemMB    int64  // GPU 显存（MB）
}

// Cracked 返回破解数量。
func (r *Report) Cracked() int { return len(r.Results) }

// Speed 每秒校验次数。
func (r *Report) Speed() float64 {
	if r.Duration <= 0 {
		return 0
	}
	return float64(r.Attempts) / r.Duration.Seconds()
}

// target 一个运行期的待爆破目标。
// target 一个待爆破目标及其运行时状态。
type target struct {
	t        *Target
	cracked  atomic.Bool
	attempts atomic.Int64
	// note 说明"为什么这个目标没走 GPU"，非空时由 planGPU 提示一次（便于定位
	// 静默回退 CPU 的原因，例如 7z 的 LZMA 条目、PDF 的 R=6）
	note string
	// lastSend 最近一批交给异步 GPU 的候选（按原顺序），供 VerifyHashEnd
	// 返回下标后回查口令；仅单 GPU 目标的流水线路径使用。
	lastSend []string
}

// gpuNote 说明某个"只能走 CPU"的目标的具体原因，供 planGPU 提示一次。
//
// 没有 GPU 目标的原因有好几种，一句"不支持 GPU"解释不了：
//   - PDF R=6：内核有，但比多线程 CPU 慢（见 pdfAES256Checker.gpu）；
//   - 7z 的 LZMA/Deflate 条目：内核只能校验 Copy 编码器（需要解压）；
//   - 密文超过 GPU 上限（WinZip AES / 7z 都要整段下发）。
func gpuNote(t *Target) string {
	if t == nil || t.GPU != nil || t.YGPU != nil {
		return ""
	}
	switch c := t.Check.(type) {
	case *pdfAES256Checker:
		if c.r == 6 {
			return i18n.T("hashac.gpu.note_r6")
		}
	case *sevenZipChecker:
		if c.datatype != z7Copy {
			return i18n.T("hashac.gpu.note_7z")
		}
	case *zipAESChecker:
		return i18n.Tf("hashac.gpu.note_cipher", cuda.MaxCipherDataLen)
	}
	return ""
}

// wordBatch 一批候选密码；同一批会同时投递给 GPU 与 CPU 消费者，
// consumed 保证「字典消耗」只按实际处理过的候选计一次（见 consumeN）。
type wordBatch struct {
	pw       []string
	consumed atomic.Int64
}

// consume 计入整批字典消耗（每批至多一次）。
func (b *wordBatch) consume(dst *atomic.Int64) { b.consumeN(dst, len(b.pw)) }

// consumeN 计入本批前 n 个候选的字典消耗。
//
// 慢速消费者（yescrypt）会把一批拆成多波处理，每波算完才推进进度；
// 快消费者可能一次性吞掉整批。用 CAS 把累计值封顶在 len(pw)，
// 这样无论谁先消费、拆成几次，字典进度都只记一次、且不超过真实行数。
func (b *wordBatch) consumeN(dst *atomic.Int64, n int) {
	if n <= 0 {
		return
	}
	total := int64(len(b.pw))
	for {
		cur := b.consumed.Load()
		if cur >= total {
			return
		}
		end := cur + int64(n)
		if end > total {
			end = total
		}
		if b.consumed.CompareAndSwap(cur, end) {
			dst.Add(end - cur)
			return
		}
	}
}

// session 一次爆破运行期间的共享状态。
type session struct {
	opts     Options
	targets  []*target
	progress *utils.ProgressReporter
	cancel   context.CancelFunc

	checked   atomic.Int64
	resultsMu sync.Mutex
	// pendingT 在飞异步批次所属的目标（单 GPU 目标流水线路径），供收尾时回查。
	pendingT *target
	results  []Result
}

// hit 记录一次命中（并发安全）：登记结果、打印、必要时立即收工。
func (s *session) hit(t *target, password string) {
	if !t.cracked.CompareAndSwap(false, true) {
		return
	}
	r := Result{Hash: t.t.Raw, Kind: t.t.Kind, Mode: t.t.Mode, Password: password}
	s.resultsMu.Lock()
	s.results = append(s.results, r)
	s.resultsMu.Unlock()

	s.progress.Emit(func() {
		if s.opts.OnCrack != nil {
			s.opts.OnCrack(r)
		}
	})
	if allCracked(s.targets) {
		s.cancel()
	}
}

// cpuCheck 用 CPU 校验单个候选集，命中即登记。
func (s *session) cpuCheck(t *target, cands []string) {
	if t.cracked.Load() || len(cands) == 0 {
		return
	}
	for _, pw := range cands {
		if t.t.Check.Check(pw) {
			s.hit(t, pw)
			return
		}
	}
}

// notice 输出一条运行期提示（已与进度行互斥）。
func (s *session) notice(level NoticeLevel, msg string) {
	if s.opts.OnNotice == nil {
		return
	}
	s.progress.Emit(func() {
		s.opts.OnNotice(level, msg)
	})
}

func allCracked(targets []*target) bool {
	for _, t := range targets {
		if !t.cracked.Load() {
			return false
		}
	}
	return true
}

// loadTargets 读取哈希文件并解析全部目标。
func loadTargets(path string, mode int) ([]*target, []Skipped, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", i18n.Tf("hashac.err.open_input", path), err)
	}
	defer f.Close()

	var (
		targets []*target
		skipped []Skipped
	)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		t, err := Parse(line, mode)
		if err != nil {
			skipped = append(skipped, Skipped{Hash: clip(line), Reason: err.Error()})
			continue
		}
		targets = append(targets, &target{t: t, note: gpuNote(t)})
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", i18n.T("hashac.err.read_input"), err)
	}
	return targets, skipped, nil
}

// Crack 使用字典对哈希文件中的目标进行离线并发爆破。
func Crack(opts Options) (*Report, error) {
	targets, skipped, err := loadTargets(opts.InputPath, opts.Mode)
	if err != nil {
		return nil, err
	}
	report := &Report{Skipped: skipped}
	if len(targets) == 0 {
		return report, errors.New(i18n.Tf("hashac.err.no_targets", len(skipped)))
	}
	report.Targets = len(targets)

	// 候选来源：字典文件或掩码枚举
	src, maskExpr, err := openSource(opts)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	report.Masked = maskExpr != nil

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	progress := utils.NewProgressReporter(opts.Progress)
	start := time.Now()
	s := &session{opts: opts, targets: targets, progress: progress, cancel: cancel}

	progress.Start(func(maxCols int) string { return progressLine(start, s, maxCols) })

	if maskExpr != nil {
		s.notice(NoticeInfo, i18n.Tf("hashac.mask.keyspace",
			maskExpr.String(), keyspaceText(maskExpr)))
	}

	plan := s.planGPU(targets)
	if plan.enabled {
		report.GPU, report.GPUMemMB = plan.name, plan.memory
		s.runMixed(ctx, src, plan, threadsOf(opts))
	} else {
		s.runCPU(ctx, src, threadsOf(opts))
	}
	progress.StopAndWait()

	report.Duration = time.Since(start)
	report.WordlistLen = s.checked.Load()

	s.resultsMu.Lock()
	report.Results = s.results
	s.resultsMu.Unlock()

	for _, t := range targets {
		report.Attempts += t.attempts.Load()
		if !t.cracked.Load() {
			report.Pending = append(report.Pending, t.t.Raw)
		}
	}

	if opts.OutputPath != "" && len(s.results) > 0 {
		if err := writeResults(opts.OutputPath, s.results); err != nil {
			return report, err
		}
	}
	return report, nil
}

// threadsOf 取归一化后的并发线程数。
func threadsOf(opts Options) int {
	if opts.Threads < 1 {
		return 1
	}
	return opts.Threads
}

// ---------------------------------------------------------------------------
// GPU / CPU 分工
// ---------------------------------------------------------------------------

// gpuPlan GPU/CPU 分工方案。
type gpuPlan struct {
	enabled bool
	device  int
	name    string
	memory  int64
	gpu     []*target // 通用 GPU 内核目标
	ygpu    []*target // yescrypt（$y$）目标，走独立的显存受限路径
	// yChunks 与 ygpu 一一对应：每个目标一次下发的候选数（取 YescryptWaveSize）。
	yChunks []int
	cpu     []*target
}

// planGPU 决定 GPU/CPU 分工（会输出相应的国际化提示）。
func (s *session) planGPU(targets []*target) *gpuPlan {
	all := &gpuPlan{cpu: targets}
	if !s.opts.GPU {
		return all
	}

	var gpuT, yGpuT, cpuT []*target
	for _, t := range targets {
		switch {
		case t.t.YGPU != nil:
			yGpuT = append(yGpuT, t)
		case t.t.GPU != nil:
			gpuT = append(gpuT, t)
		default:
			cpuT = append(cpuT, t)
		}
	}
	// 逐个说明留在 CPU 的原因（去重），免得用户只看到"不支持 GPU"却不知为何
	notes := map[string]bool{}
	for _, t := range cpuT {
		if t.note != "" && !notes[t.note] {
			notes[t.note] = true
			s.notice(NoticeInfo, t.note)
		}
	}
	if len(gpuT) == 0 && len(yGpuT) == 0 {
		s.notice(NoticeWarn, i18n.T("hashac.gpu.unsupported"))
		return all
	}
	if !cuda.Privileged() {
		s.notice(NoticeWarn, i18n.T("hashac.gpu.needs_root"))
		return all
	}
	if !cuda.Compiled() {
		s.notice(NoticeWarn, i18n.T("hashac.gpu.not_compiled"))
		return all
	}
	dev, err := cuda.DefaultDevice()
	if err != nil {
		s.notice(NoticeWarn, i18n.T("hashac.gpu.no_device"))
		return all
	}

	s.notice(NoticeOK, i18n.Tf("hashac.gpu.enabled", dev.Name, dev.MemoryMB))
	if len(cpuT) > 0 {
		s.notice(NoticeInfo, i18n.Tf("hashac.gpu.partial", len(gpuT)+len(yGpuT), len(cpuT)))
	}

	// 唤醒显卡：空载时 GPU 停在低功耗档（P8，核心频率几百 MHz），驱动只对
	// 持续负载提频。先用真实目标打满一小段时间把频率拉起来，
	// 否则整场爆破都跑在低档上（表现为掉速、远低于 hashcat）。
	s.notice(NoticeInfo, i18n.Tf("hashac.gpu.warmup", cuda.WarmUpDuration))
	if len(gpuT) > 0 {
		if err := cuda.WarmUpHash(*gpuT[0].t.GPU, dev.Index, cuda.WarmUpDuration); err != nil {
			s.notice(NoticeWarn, i18n.Tf("hashac.gpu.runtime_error", err))
			cpuT = append(gpuT, cpuT...)
			gpuT = nil
		}
	}
	if len(yGpuT) > 0 {
		if err := cuda.WarmUpYescrypt(*yGpuT[0].t.YGPU, dev.Index, cuda.WarmUpDuration); err != nil {
			s.notice(NoticeWarn, i18n.Tf("hashac.gpu.runtime_error", err))
			cpuT = append(yGpuT, cpuT...)
			yGpuT = nil
		}
	}
	if len(gpuT) == 0 && len(yGpuT) == 0 {
		return all
	}

	// yescrypt 的并发度由显存决定：块大小取内核一次能并发的候选数。
	// 块小于它就是拿掉 GPU 并发度（内核「一线程一候选」，耗时由最慢的
	// warp 决定，块变小并不会更快）。
	chunks := make([]int, len(yGpuT))
	for i, t := range yGpuT {
		chunk := hashacYescryptChunkFallback
		if wave, err := cuda.YescryptWaveSize(t.t.YGPU.NLog2, t.t.YGPU.R, dev.Index); err == nil && wave > 0 {
			chunk = wave
		}
		chunks[i] = chunk
	}

	return &gpuPlan{
		enabled: true,
		device:  dev.Index,
		name:    dev.Name,
		memory:  dev.MemoryMB,
		gpu:     gpuT,
		ygpu:    yGpuT,
		yChunks: chunks,
		cpu:     cpuT,
	}
}

// ---------------------------------------------------------------------------
// 爆破管线
// ---------------------------------------------------------------------------

// openSource 按「字典文件 / 掩码」二选一构造候选来源。
//
// 返回的 *mask.Mask 非 nil 表示来源是掩码枚举（供提示 keyspace 用）。
func openSource(opts Options) (mask.Source, *mask.Mask, error) {
	if opts.Mask != "" {
		m, err := mask.Parse(opts.Mask)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", i18n.T("hashac.err.mask"), err)
		}
		return mask.NewEnumerator(m), m, nil
	}
	f, err := os.Open(opts.WordlistPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", i18n.T("hashac.err.open_dict"), err)
	}
	return mask.NewFileSource(f), nil, nil
}

// keyspaceText 把 keyspace 渲染为文本；饱和时追加 "+" 表示实际更多。
func keyspaceText(m *mask.Mask) string {
	s := strconv.FormatUint(m.Keyspace(), 10)
	if m.Saturated() {
		s += "+"
	}
	return s
}

// checkAll 用单个候选依次校验给定目标集合。
func (s *session) checkAll(targets []*target, pw string) {
	for _, t := range targets {
		if t.cracked.Load() {
			continue
		}
		t.attempts.Add(1)
		if t.t.Check.Check(pw) {
			s.hit(t, pw)
		}
	}
}

// runCPU 单读者 + 多工作协程的纯 CPU 爆破（默认路径）。
func (s *session) runCPU(ctx context.Context, src mask.Source, threads int) {
	jobs := make(chan string, 4096)
	go func() {
		defer close(jobs)
		src.Each(func(pw string) bool {
			select {
			case <-ctx.Done():
				return false
			case jobs <- pw:
				return true
			}
		})
	}()

	var wg sync.WaitGroup
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pw := range jobs {
				if ctx.Err() != nil {
					return
				}
				s.checked.Add(1)
				s.checkAll(s.targets, pw)
			}
		}()
	}
	wg.Wait()
}

// runMixed GPU + CPU 混合管线：读者按批读字典/枚举掩码，分发协程把同一批候选
// 同时投递给 GPU 消费者（单协程）与 CPU 工作协程（多协程）。
func (s *session) runMixed(ctx context.Context, src mask.Source, plan *gpuPlan, threads int) {
	// 批大小：配合多槽位异步流水线，让 GPU 持续工作。
	// 8 个槽位 × 131072 = 1M 候选同时在飞，GPU 不会空闲。
	const batchSize = 131072

	raw := make(chan *wordBatch, 4)
	var gpuCh, yGpuCh, cpuCh chan *wordBatch
	// 通用 GPU 目标与 yescrypt（$y$）目标各走一条通道：两者对显存、
	// 批量与流水线的要求完全不同，绑在一起会互相拖累。
	if len(plan.gpu) > 0 {
		gpuCh = make(chan *wordBatch, 2)
	}
	if len(plan.ygpu) > 0 {
		yGpuCh = make(chan *wordBatch, 2)
	}
	if len(plan.cpu) > 0 {
		cpuCh = make(chan *wordBatch, 8)
	}

	// 读者：按批读入候选。
	//
	// 掩码枚举是单协程的，便宜哈希（裸 MD5 等）的 GPU 内核只要几十微秒，
	// 单协程生成候选（~52M/s）喂不满显卡（~300M/s）。有 GPU 目标且来源是
	// 掩码枚举时，按 CPU 核数并行枚举：每个协程独立分段、独立攒批，发送到
	// 同一个 raw 通道（顺序不保证，但爆破只要不重不漏）。
	go func() {
		defer close(raw)
		batch := make([]string, 0, batchSize)
		flush := func() bool {
			if len(batch) == 0 {
				return true
			}
			send := batch
			batch = make([]string, 0, batchSize)
			select {
			case <-ctx.Done():
				return false
			case raw <- &wordBatch{pw: send}:
				return true
			}
		}

		// 并行枚举：每个协程自己的攒批，互不影响
		if pe, ok := src.(interface {
			EachParallel(int, func(string))
		}); ok && len(plan.gpu) > 0 {
			n := runtime.GOMAXPROCS(0)
			if n > 8 {
				n = 8
			}
			var wg sync.WaitGroup
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					local := make([]string, 0, batchSize)
					localFlush := func() bool {
						if len(local) == 0 {
							return true
						}
						send := local
						local = make([]string, 0, batchSize)
						select {
						case <-ctx.Done():
							return false
						case raw <- &wordBatch{pw: send}:
							return true
						}
					}
					pe.EachParallel(n, func(pw string) {
						local = append(local, pw)
						if len(local) >= batchSize {
							localFlush()
						}
					})
					localFlush()
				}()
			}
			wg.Wait()
			return
		}

		src.Each(func(pw string) bool {
			batch = append(batch, pw)
			if len(batch) >= batchSize {
				return flush()
			}
			return true
		})
		flush()
	}()

	// 分发：同一批候选同时投给两侧（只读共享，无需拷贝）
	go func() {
		defer func() {
			if gpuCh != nil {
				close(gpuCh)
			}
			if yGpuCh != nil {
				close(yGpuCh)
			}
			if cpuCh != nil {
				close(cpuCh)
			}
		}()
		for b := range raw {
			if gpuCh != nil {
				select {
				case <-ctx.Done():
					return
				case gpuCh <- b:
				}
			}
			if yGpuCh != nil {
				select {
				case <-ctx.Done():
					return
				case yGpuCh <- b:
				}
			}
			if cpuCh != nil {
				select {
				case <-ctx.Done():
					return
				case cpuCh <- b:
				}
			}
		}
	}()

	var wg sync.WaitGroup
	if gpuCh != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.gpuLoop(ctx, gpuCh, plan)
		}()
	}
	if yGpuCh != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.yescryptLoop(ctx, yGpuCh, plan)
		}()
	}
	if cpuCh != nil {
		for i := 0; i < threads; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for b := range cpuCh {
					if ctx.Err() != nil {
						return
					}
					b.consume(&s.checked)
					for _, pw := range b.pw {
						s.checkAll(plan.cpu, pw)
					}
				}
			}()
		}
	}
	wg.Wait()
}

// gpuLoop GPU 消费者：每批候选下发给 GPU，超出该目标长度上限的候选与 GPU 故障时走 CPU 兜底。
//
// 单 GPU 目标走多槽位异步流水线：多个批次同时在飞，GPU 持续工作不空闲。
// 只有当流水线满或通道关闭时才收结果，最大化 GPU 利用率。
func (s *session) gpuLoop(ctx context.Context, ch <-chan *wordBatch, plan *gpuPlan) {
	gpuOn := true
	fallbackNoticed := false

	// 多槽位流水线：多个批次同时在飞，GPU 持续工作。
	// 环大小取自 native（cuda.PipelineSlots）：更大就会在 begin 里阻塞等最老的
	// 槽位（该批在飞但主机停工），更小则喂不满 GPU。
	numSlots := cuda.PipelineSlots()
	if numSlots < 1 {
		numSlots = 1
	}
	type slotState struct {
		handle int
		target *target
		sent   []string
	}
	slots := make([]*slotState, numSlots)
	slotIdx := 0

	// 收指定槽位的结果
	collect := func(slot *slotState) {
		if slot == nil {
			return
		}
		idx, err := cuda.VerifyHashEnd(slot.handle, plan.device)
		if err != nil {
			// GPU 出错：这批候选一枚都没校验过，交给 CPU 兜底，不能丢候选
			gpuOn = false
			if !fallbackNoticed {
				fallbackNoticed = true
				s.notice(NoticeWarn, i18n.Tf("hashac.gpu.runtime_error", err))
			}
			s.cpuCheck(slot.target, slot.sent)
			return
		}
		if idx < 0 {
			return
		}
		if slot.target.t.Check.Check(slot.sent[idx]) {
			s.hit(slot.target, slot.sent[idx])
		}
	}

	// 收所有在飞批次的结果（通道关闭 / 提前收工时调用，避免槽位一直挂在 native 侧）
	collectAll := func() {
		for _, slot := range slots {
			collect(slot)
		}
		slots = make([]*slotState, numSlots)
		slotIdx = 0
	}

	for b := range ch {
		if ctx.Err() != nil {
			collectAll()
			return
		}
		b.consume(&s.checked)

		// 超过通用单候选上限的密码，任何算法都只能由 CPU 校验
		var fit, over []string
		for _, pw := range b.pw {
			if len(pw) > cuda.MaxPasswordLen {
				over = append(over, pw)
			} else {
				fit = append(fit, pw)
			}
		}

		if !gpuOn {
			for _, t := range plan.gpu {
				if t.cracked.Load() {
					continue
				}
				t.attempts.Add(int64(len(b.pw)))
				for _, pw := range b.pw {
					if t.t.Check.Check(pw) {
						s.hit(t, pw)
						break
					}
				}
			}
			continue
		}

		if len(plan.gpu) == 1 {
			t := plan.gpu[0]
			if t.cracked.Load() {
				continue
			}
			t.attempts.Add(int64(len(b.pw)))

			var send, unfit []string
			for _, pw := range fit {
				if cuda.HashPasswordFits(t.t.GPU.Algo, pw) {
					send = append(send, pw)
				} else {
					unfit = append(unfit, pw)
				}
			}
			cands := append(over, unfit...)

			// 环满则先收最老的一批，腾出槽位再提交新批次：
			// 反过来做的话，新批次会在 native 侧撞上「槽位全满」的兜底路径而
			// 阻塞到最老那批算完，GPU 这段时间没有新内核可跑。
			if slots[slotIdx] != nil {
				collect(slots[slotIdx])
				slots[slotIdx] = nil
			}
			if gpuOn && len(send) > 0 {
				h, err := cuda.VerifyHashAsync(*t.t.GPU, send, plan.device)
				switch {
				case err != nil:
					gpuOn = false
					if !fallbackNoticed {
						fallbackNoticed = true
						s.notice(NoticeWarn, i18n.Tf("hashac.gpu.runtime_error", err))
					}
					s.cpuCheck(t, b.pw)
				default:
					slots[slotIdx] = &slotState{handle: h, target: t, sent: send}
					t.lastSend = send
					slotIdx = (slotIdx + 1) % numSlots
					// GPU 在飞，CPU 只校验进不了 GPU 的候选
					s.cpuCheck(t, cands)
					continue
				}
			} else if !gpuOn {
				s.cpuCheck(t, b.pw)
			} else {
				s.cpuCheck(t, cands)
			}
			continue
		}

		// 多 GPU 目标：同步路径（每个目标一批，结果一致）
		for _, t := range plan.gpu {
			if ctx.Err() != nil {
				return
			}
			if t.cracked.Load() {
				continue
			}
			t.attempts.Add(int64(len(b.pw)))

			var send, unfit []string
			for _, pw := range fit {
				if cuda.HashPasswordFits(t.t.GPU.Algo, pw) {
					send = append(send, pw)
				} else {
					unfit = append(unfit, pw)
				}
			}
			cands := append(over, unfit...)

			if gpuOn && len(send) > 0 {
				hit, err := s.confirmGPU(t, send, plan.device)
				switch {
				case err != nil:
					gpuOn = false
					if !fallbackNoticed {
						fallbackNoticed = true
						s.notice(NoticeWarn, i18n.Tf("hashac.gpu.runtime_error", err))
					}
					s.cpuCheck(t, b.pw)
				case hit:
					continue
				}
			} else if !gpuOn {
				s.cpuCheck(t, b.pw)
			}
			if !t.cracked.Load() {
				s.cpuCheck(t, cands)
			}
		}
	}

	// 通道关闭，收所有在飞批次的结果
	collectAll()
}

// hashacYescryptChunkFallback 是拿不到内核并发度时的保守块大小。
//
// 块不能太小：yescrypt 内核是「一线程一候选」，耗时由最慢的一个 warp 决定，
// 块小于显存能容纳的候选数并不会更快，只会把并发度白白扔掉。
const hashacYescryptChunkFallback = 256

// yescryptLoop GPU 消费者（$y$ 目标）。
//
// 与通用 GPU 内核分开：yescrypt 每个候选要独占一块 16·N·r 字节的 v 数组
// （libxcrypt 默认参数约 16 MiB），因此不能像快哈希那样多批同时在飞。
// 这里按显存能容纳的候选数分波下发，每波真正算完才推进进度；
// 波大小低于内核并发度会让吞吐掉好几倍（实测 178→40 掉到四分之一）。
func (s *session) yescryptLoop(ctx context.Context, ch <-chan *wordBatch, plan *gpuPlan) {
	gpuOn := true
	fallbackNoticed := false

	for b := range ch {
		if ctx.Err() != nil {
			return
		}

		// 超过 GPU 单候选上限的密码只能由 CPU 校验
		var send, over []string
		for _, pw := range b.pw {
			if len(pw) > cuda.MaxPasswordLen {
				over = append(over, pw)
			} else {
				send = append(send, pw)
			}
		}

		for i, t := range plan.ygpu {
			if ctx.Err() != nil {
				return
			}
			if t.cracked.Load() {
				continue
			}
			chunk := hashacYescryptChunkFallback
			if i < len(plan.yChunks) && plan.yChunks[i] > 0 {
				chunk = plan.yChunks[i]
			}

			if gpuOn && len(send) > 0 {
				if err := s.verifyYescryptChunks(ctx, b, t, send, chunk, plan.device); err != nil {
					// 显存不够或内核出错：本批剩余候选已由 verifyYescryptChunks
					// 交给 CPU，后续批次也改走 CPU，只提示一次
					gpuOn = false
					if !fallbackNoticed {
						fallbackNoticed = true
						s.notice(NoticeWarn, i18n.Tf("hashac.gpu.runtime_error", err))
					}
				}
			} else if !gpuOn && len(send) > 0 {
				s.checkBatchCounted(b, t, send)
			}

			// 超长候选始终由 CPU 校验（每波 GPU 都校验不了的候选）
			s.checkBatchCounted(b, t, over)
		}
	}
}

// verifyYescryptChunks 把候选按波下发 yescrypt GPU 校验，返回错误表示 GPU 不可用。
//
// 每波校验**真正完成后**才计入 attempts 与字典进度：一批 131072 个候选
// 在默认参数下要跑几十分钟，若在提交时一次性计数，速率会先虚高再持续下滑，
// 进度条也会长时间不动。
func (s *session) verifyYescryptChunks(ctx context.Context, b *wordBatch, t *target,
	cands []string, chunk, device int) error {
	if chunk < 1 {
		chunk = hashacYescryptChunkFallback
	}
	for off := 0; off < len(cands); {
		if ctx.Err() != nil {
			return nil
		}
		if t.cracked.Load() {
			return nil
		}
		end := off + chunk
		if end > len(cands) {
			end = len(cands)
		}
		part := cands[off:end]

		idx, err := cuda.VerifyYescrypt(*t.t.YGPU, part, device)
		if err != nil {
			// 这一波及后续候选一枚都没在 GPU 上校验过，交给 CPU 兜底
			s.checkBatchCounted(b, t, cands[off:])
			return err
		}
		t.attempts.Add(int64(len(part)))
		b.consumeN(&s.checked, len(part))
		off = end

		if idx >= 0 {
			// GPU 只做派生密钥比对，仍然 CPU 复核一次，避免与库实现差异误报
			pw := part[idx]
			if t.t.Check.Check(pw) {
				s.hit(t, pw)
				return nil
			}
			// 误报：内核给的是本波最小的匹配下标，真正的命中可能在其后。
			// 本波已在上面计入 attempts，这里只补查剩余候选、不重复计数。
			for _, rest := range part[idx+1:] {
				if t.cracked.Load() {
					return nil
				}
				if t.t.Check.Check(rest) {
					s.hit(t, rest)
					return nil
				}
			}
		}
	}
	return nil
}

// checkBatchCounted 在 CPU 上逐个校验候选，并同步推进 attempts 与字典进度。
//
// 只在真正校验完一个候选后计数，慢速算法（yescrypt）的速率曲线才不会失真。
func (s *session) checkBatchCounted(b *wordBatch, t *target, cands []string) {
	if len(cands) == 0 {
		return
	}
	n := 0
	for _, pw := range cands {
		if t.cracked.Load() {
			break
		}
		n++
		t.attempts.Add(1)
		if t.t.Check.Check(pw) {
			s.hit(t, pw)
			break
		}
	}
	b.consumeN(&s.checked, n)
}

// confirmGPU 向 GPU 索取命中候选并用 CPU 复核，确认后登记结果。
//
// GPU 对 ZipCrypto 之类只能做弱校验（头部 1~2 字节），命中可能是误报；
// 因此逐个 CPU 复核，把误报的候选剔除后重新扫描本批剩余部分。返回：
//   - (true, nil)  已确认命中并登记
//   - (false, nil) 本批已扫完且无真实命中
//   - (false, err) GPU 出错，调用方应回退 CPU
func (s *session) confirmGPU(t *target, batch []string, device int) (bool, error) {
	cands := batch
	for len(cands) > 0 {
		idx, err := cuda.VerifyHash(*t.t.GPU, cands, device)
		if err != nil {
			return false, err
		}
		if idx < 0 {
			return false, nil
		}
		if t.t.Check.Check(cands[idx]) {
			s.hit(t, cands[idx])
			return true, nil
		}
		cands = append(cands[:idx], cands[idx+1:]...)
	}
	return false, nil
}

// writeResults 把破解结果按 hashcat 的 hash:password 形式写入文件。
func writeResults(path string, results []Result) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("hashac.err.create_out"), err)
	}
	defer f.Close()

	w := bufio.NewWriter(f)
	for _, r := range results {
		if _, err := fmt.Fprintf(w, "%s:%s\n", r.Hash, r.Password); err != nil {
			return fmt.Errorf("%s: %w", i18n.T("hashac.err.write_out"), err)
		}
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("%s: %w", i18n.T("hashac.err.write_out"), err)
	}
	return nil
}
