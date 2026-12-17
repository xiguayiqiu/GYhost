//go:build !windows

// 非 Windows 平台：LSASS 内存转储不可用。
package winhash

import (
	"io"

	"gyhost/internal/i18n"
)

// dumpLSASS 在非 Windows 平台直接报错（live 转储依赖 Windows API）。
func dumpLSASS(outputPath string, notice io.Writer) error {
	return newErr(i18n.T("winhash.err.live_platform"))
}
