package winhash

import (
	"fmt"
	"io"

	"gyhost/internal/i18n"
	"gyhost/internal/utils"
)

// NoticeLevel 是运行期提示的级别。
type NoticeLevel int

// 提示级别常量。
const (
	NoticeInfo NoticeLevel = iota
	NoticeOK
	NoticeWarn
)

// noticePrinter 返回运行期提示的打印函数（全部写入 stderr，
// 保证 stdout 只有计算结果）。配色按级别区分：[*] 蓝、[✓] 绿、[!] 黄。
//
// w 为 nil 时静默（-q）。
func noticePrinter(w io.Writer) func(NoticeLevel, string) {
	if w == nil {
		return func(NoticeLevel, string) {}
	}
	return func(level NoticeLevel, msg string) {
		switch level {
		case NoticeOK:
			utils.Successf(w, "%s", msg)
		case NoticeWarn:
			utils.Warnf(w, "%s", msg)
		default:
			utils.Infof(w, "%s", msg)
		}
	}
}

// printRow 输出一行结果（彩色），形如：
//
//	[+] password                  LM = e52cac67419a9a224a3b108f3fa6cb6d
//
// 密码用粗体强调并对齐到固定列宽，类型用暗色弱化。
func printRow(w io.Writer, r Row) {
	label := utils.PadRight(utils.Bold("%s", r.Password), 24)
	utils.Plainf(w, "%s", i18n.Tf("winhash.line.format",
		utils.Success("[+]"), label, utils.Dim("%s", r.Type), r.Value))
}

// writeRow 写一行纯文本记录到文件，形如 "NT:8846f7ea..."，便于 grep 与脚本处理。
func writeRow(w io.Writer, r Row) {
	fmt.Fprintf(w, "%s:%s\n", r.Type, r.Value)
}
