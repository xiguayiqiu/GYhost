package hashac

import (
	"fmt"
	"strings"
	"time"

	"gyhost/internal/i18n"
	"gyhost/internal/utils"
)

// 实时进度渲染复用 internal/utils 的 ProgressReporter（TTY 覆盖行 / 非 TTY 间隔整行）。

// maxTrying 是「尝试中」列表最多展示的目标数。
const maxTrying = 3

// progressLine 生成当前进度行（含颜色，文案已国际化）。
//
// maxCols 为整行可用的最大可见列数（0 表示不限）。行内最不关键的「尝试中」
// 目标列表会按可用宽度自适应裁剪，保证整行不折行——折行会让 \r 覆盖失效并刷屏。
func progressLine(start time.Time, s *session, maxCols int) string {
	var (
		cracked int
		total   int64
		pending []string
	)
	for _, t := range s.targets {
		total += t.attempts.Load()
		if t.cracked.Load() {
			cracked++
			continue
		}
		pending = append(pending, fmt.Sprintf("%s(-m %s) %s",
			utils.Warn("%s", t.t.Label()),
			utils.Info("%d", t.t.Mode),
			utils.Title("%s", utils.HumanCount(t.attempts.Load()))))
	}

	elapsed := time.Since(start).Seconds()
	speed := float64(0)
	if elapsed > 0 {
		speed = float64(total) / elapsed
	}

	headKey := "hashac.progress.head"
	if s.opts.Mask != "" {
		headKey = "hashac.progress.head_mask"
	}
	head := i18n.Tf(headKey,
		utils.Success("%s", i18n.Tf("hashac.progress.cracked", cracked, len(s.targets))),
		utils.Title("%s", utils.HumanCount(s.checked.Load())),
		utils.Info("%s", utils.HumanCount(total)))

	tail := i18n.Tf("hashac.progress.tail",
		utils.Info("%s", i18n.Tf("hashac.progress.rate", utils.HumanRate(speed))),
		utils.Title("%.1fs", elapsed))

	mid := " " + i18n.T("hashac.progress.finished")
	if len(pending) > 0 {
		// 头尾是关键信息，先扣掉它们占用的宽度，余下的留给「尝试中」列表
		mid = fitTrying(pending, maxCols, utils.VisibleLen(head)+1+utils.VisibleLen(tail))
	}
	return utils.TruncateVisible(head+mid+" "+tail, maxCols)
}

// fitTrying 拼出「尝试中」片段，最多展示 maxTrying 个目标。
//
// used 为头尾已占用的可见列数；放不下任何目标时整段省略，
// 这样窄终端下仍能保住进度、速率与耗时这些关键信息。
func fitTrying(pending []string, maxCols, used int) string {
	limit := len(pending)
	if limit > maxTrying {
		limit = maxTrying
	}
	for n := limit; n >= 1; n-- {
		suffix := ""
		if n < len(pending) {
			suffix = i18n.Tf("hashac.progress.more", utils.HumanCount(int64(len(pending))))
		}
		seg := " " + i18n.Tf("hashac.progress.trying", strings.Join(pending[:n], ", ")+suffix)
		if maxCols <= 0 || used+utils.VisibleLen(seg) <= maxCols {
			return seg
		}
	}
	return ""
}
