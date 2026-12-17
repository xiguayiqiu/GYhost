//go:build !windows

// 非 Windows 平台：live 模式不可用。
package winhash

import "gyhost/internal/i18n"

// openLiveLSASS 在非 Windows 平台直接报错。
func openLiveLSASS() (procMem, error) {
	return nil, newErr(i18n.T("winhash.err.live_platform"))
}
