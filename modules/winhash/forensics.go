package winhash

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"

	"gyhost/internal/cuda"
	"gyhost/internal/i18n"
	"gyhost/internal/utils"
)

// newErr 构造一个错误。
func newErr(s string) error { return errors.New(s) }

// errorsIsHelp 判断 flag 错误是否为 -h/--help。
func errorsIsHelp(err error) bool { return errors.Is(err, flag.ErrHelp) }

// runForensics 执行取证提取子命令（sam / lsa）。
//
// 用法：
//
//	gyhost winhash sam  -i [SAM hive] -s [SYSTEM hive]   # SAM+SYSTEM 提取账户哈希
//	gyhost winhash lsa  -i [lsass.dmp]                   # LSASS 内存转储提取凭证
//
// 均支持 -o 写文件与 -q 静默。文件名以 .save/.dmp/.raw 等结尾也可自动识别。
func (m *Module) runForensics(args []string) error {
	op := args[0]
	fs := flag.NewFlagSet("gyhost winhash "+op, flag.ContinueOnError)
	fs.SetOutput(new(strings.Builder)) // 由本模块自行输出提示，避免重复打印

	var (
		input    string
		system   string
		output   string
		wordlist string
		live     bool
		quiet    bool
		gpu      bool
		dump     bool
	)
	fs.StringVar(&input, "i", "", i18n.T("winhash.flag.fs_input"))
	fs.StringVar(&input, "input", "", i18n.T("winhash.flag.fs_input"))
	fs.StringVar(&system, "s", "", i18n.T("winhash.flag.fs_system"))
	fs.StringVar(&system, "system", "", i18n.T("winhash.flag.fs_system"))
	fs.StringVar(&output, "o", "", i18n.T("winhash.flag.out"))
	fs.StringVar(&output, "out", "", i18n.T("winhash.flag.out"))
	fs.StringVar(&wordlist, "w", "", i18n.T("winhash.flag.wordlist"))
	fs.StringVar(&wordlist, "wordlist", "", i18n.T("winhash.flag.wordlist"))
	fs.BoolVar(&live, "l", false, i18n.T("winhash.flag.live"))
	fs.BoolVar(&live, "live", false, i18n.T("winhash.flag.live"))
	fs.BoolVar(&quiet, "q", false, i18n.T("winhash.flag.quiet"))
	fs.BoolVar(&quiet, "quiet", false, i18n.T("winhash.flag.quiet"))
	fs.BoolVar(&gpu, "g", false, i18n.T("winhash.flag.gpu"))
	fs.BoolVar(&gpu, "gpu", false, i18n.T("winhash.flag.gpu"))
	fs.BoolVar(&dump, "dump", false, i18n.T("winhash.flag.dump"))
	fs.Usage = func() { fmt.Println(m.Usage()) }

	if err := fs.Parse(args[1:]); err != nil {
		if errorsIsHelp(err) {
			fmt.Println(m.Usage())
			return nil
		}
		return err
	}
	if op == "sam" && (live || dump) {
		return newErr(i18n.T("winhash.err.live_sam"))
	}
	var notice io.Writer = os.Stderr
	if quiet {
		notice = nil
	}
	notify := noticePrinter(notice)

	// --dump：直接转储运行中的 LSASS 进程内存（隐含 live），需要 -o 输出路径。
	if dump {
		if output == "" {
			fmt.Println(m.Usage())
			return newErr(i18n.T("winhash.err.dump_need_out"))
		}
		if err := dumpLSASS(output, notice); err != nil {
			return err
		}
		notify(NoticeOK, i18n.Tf("winhash.info.dump_done", output))
		return nil
	}
	if !live && input == "" {
		fmt.Println(m.Usage())
		return newErr(i18n.Tf("winhash.err.fs_input", op))
	}

	// 报告彩色仅在直接输出到终端（且不写文件）时启用，写文件保持纯文本。
	useColor := output == "" && utils.IsTerminal(os.Stdout)

	var report string
	var targets []ntCrackTarget
	var err error
	switch op {
	case "sam":
		if wordlist != "" {
			// sam 只提取账户哈希，不做字典破解（-w 仅对 lsa 生效）。
			notify(NoticeInfo, i18n.T("winhash.info.sam_no_crack"))
			wordlist = ""
		}
		report, targets, err = extractSAM(input, system, useColor)
		if err != nil {
			return err
		}
	case "lsa":
		if live {
			report, targets, err = extractLSASSLive(useColor)
		} else {
			report, targets, err = extractLSASS(input, useColor)
		}
		if err != nil {
			return err
		}
	default:
		return newErr(i18n.Tf("winhash.err.op_unknown", op))
	}
	if wordlist != "" {
		report += buildCrackedSection(targets, wordlist, gpu, notice, notify, useColor)
	}
	if output != "" {
		fh, err := os.Create(output)
		if err != nil {
			return newErr(i18n.Tf("winhash.err.create_out", err))
		}
		if _, err := io.WriteString(fh, report); err != nil {
			fh.Close()
			return newErr(i18n.Tf("winhash.err.write_out", err))
		}
		if err := fh.Close(); err != nil {
			return newErr(i18n.Tf("winhash.err.write_out", err))
		}
		notify(NoticeOK, i18n.Tf("winhash.info.dec_saved", 1, output))
		return nil
	}

	fmt.Println(report)
	notify(NoticeInfo, i18n.Tf("winhash.info.dec_total", 1))
	return nil
}

// ntCrackTarget 一个待字典破解的 NT 哈希目标。
type ntCrackTarget struct {
	user string
	rid  int
	nt   string
}

// extractSAM 读取 SAM 与 SYSTEM hive，生成报告文本。
// color 控制报告是否带 ANSI 颜色（仅 TTY 输出时启用）。
func extractSAM(samPath, systemPath string, color bool) (string, []ntCrackTarget, error) {
	if systemPath == "" {
		return "", nil, newErr(i18n.T("winhash.err.fs_system_missing"))
	}
	sysData, err := os.ReadFile(systemPath)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", i18n.Tf("winhash.err.fs_read", systemPath), err)
	}
	si, err := SystemHive(sysData)
	if err != nil {
		return "", nil, err
	}
	bootkey, err := hex.DecodeString(si.BootKey)
	if err != nil {
		return "", nil, err
	}
	samData, err := os.ReadFile(samPath)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", i18n.Tf("winhash.err.fs_read", samPath), err)
	}
	res, err := SAMHive(samData, bootkey)
	if err != nil {
		return "", nil, err
	}

	var sb strings.Builder
	sb.WriteString(styled(color, utils.StyleTitle, i18n.T("winhash.fs.sam.title")) + "\r\n")
	sb.WriteString(samKv(color, i18n.T("winhash.fs.sam.machine"), si.MachineName) + "\r\n")
	sb.WriteString(samKv(color, i18n.T("winhash.fs.sam.ccs"), si.CurrentControlSet) + "\r\n")
	sb.WriteString(samHashLine(color, i18n.T("winhash.fs.sam.bootkey"), si.BootKey) + "\r\n")
	sb.WriteString(samHashLine(color, i18n.T("winhash.fs.sam.hbootkey"), res.HBootKey) + "\r\n")
	sb.WriteString(samKv(color, i18n.T("winhash.fs.sam.sid"), res.MachineSID) + "\r\n")
	var targets []ntCrackTarget
	for _, u := range res.Users {
		sb.WriteString(samUserLine(color, u) + "\r\n")
		targets = append(targets, ntCrackTarget{user: u.User, rid: u.RID, nt: u.NT})
	}
	return sb.String(), targets, nil
}

// samKv 生成 SAM 报告的一行「标签: 值」；彩色时标签蓝色、值白色加粗。
func samKv(color bool, label, value string) string {
	if !color {
		return label + ": " + value
	}
	return utils.Style(utils.StyleInfo, "%s", label) + ": " + utils.Style(utils.StyleBold, "%s", value)
}

// samHashLine 生成 SAM 报告的一行「标签: 值」；彩色时标签蓝色、值暗色（密钥/摘要）。
func samHashLine(color bool, label, value string) string {
	if !color {
		return label + ": " + value
	}
	return utils.Style(utils.StyleInfo, "%s", label) + ": " + utils.Style(utils.StyleDim, "%s", value)
}

// samUserLine 生成 SAM 账户行（pypykatz 格式 user:rid:LM:NT:::）；
// 彩色时用户名白色加粗、LM/NT 哈希暗色。
func samUserLine(color bool, u SAMSecret) string {
	if !color {
		return i18n.Tf("winhash.fs.sam.user", u.User, u.RID, u.LM, u.NT)
	}
	user := utils.Style(utils.StyleBold, "%s", u.User)
	lm := utils.Style(utils.StyleDim, "%s", u.LM)
	nt := utils.Style(utils.StyleDim, "%s", u.NT)
	return i18n.Tf("winhash.fs.sam.user", user, u.RID, lm, nt)
}

// extractLSASS 读取 lsass 内存转储（minidump 或物理内存镜像），生成报告文本。
// color 控制报告是否带 ANSI 颜色（仅 TTY 输出时启用）。
func extractLSASS(path string, color bool) (string, []ntCrackTarget, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", i18n.Tf("winhash.err.fs_read", path), err)
	}
	var res *LSASSResult
	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte("MDMP")):
		res, err = ParseLSASS(data)
	case isRawDump(data):
		// 进程 raw 镜像（dumpLSASS --dump 生成的 "GYHOSTRAW"）：按段表重建
		// 虚拟地址映射，无需页表遍历。
		rd, err2 := openRawDump(data)
		if err2 != nil {
			return "", nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.raw_parse"), err2)
		}
		res, err = parseLSASSFrom(rd)
	default:
		// 非 minidump：尝试作为物理内存镜像解析（页表遍历）。
		rm, err2 := openRawMem(data)
		if err2 != nil {
			return "", nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.raw_parse"), err2)
		}
		res, err = parseLSASSFrom(rm)
	}
	if err != nil {
		return "", nil, err
	}
	report, targets := renderLSASSReport(res, color)
	return report, targets, nil
}

// extractLSASSLive 直接读取运行中的 LSASS 进程（仅 Windows，需管理员权限）。
// color 控制报告是否带 ANSI 颜色（仅 TTY 输出时启用）。
func extractLSASSLive(color bool) (string, []ntCrackTarget, error) {
	m, err := openLiveLSASS()
	if err != nil {
		return "", nil, err
	}
	res, err := parseLSASSFrom(m)
	if err != nil {
		return "", nil, err
	}
	report, targets := renderLSASSReport(res, color)
	return report, targets, nil
}

// renderLSASSReport 生成 LSASS 会话报告与 NT 破解目标。
//
// 布局为会话卡片式：标题 → 每个会话一个分组（会话头 + 对齐的字段行），
// 会话内的各认证包用包名做小节。color 为 true 时输出带 ANSI 颜色：
// 标题青色、包名绿色、字段标签蓝色、值白色加粗、暗色辅助信息。
func renderLSASSReport(res *LSASSResult, color bool) (string, []ntCrackTarget) {
	var sb strings.Builder
	sb.WriteString(styled(color, utils.StyleTitle, i18n.T("winhash.fs.lsa.title")) + "\r\n")
	sb.WriteString(styled(color, utils.StyleDim, i18n.Tf("winhash.fs.lsa.info", res.Arch, res.BuildNumber)) + "\r\n")
	for i, s := range res.Sessions {
		sb.WriteString("\r\n")
		sb.WriteString(styled(color, utils.StyleTitle, i18n.Tf("winhash.fs.lsa.session", i+1)) + "\r\n")
		sb.WriteString(styled(color, utils.StyleDim, strings.Repeat("-", 46)) + "\r\n")
		sb.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), s.Username) + "\r\n")
		sb.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), s.DomainName) + "\r\n")
		if s.LogonServer != "" {
			sb.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.logonserver"), s.LogonServer) + "\r\n")
		}
		if s.LogonTime != 0 {
			sb.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.sessionid"), fmt.Sprintf("%d", s.SessionID)) + "\r\n")
		}
		sb.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.authid"), fmt.Sprintf("%d (%x)", s.AuthID, s.AuthID)) + "\r\n")
		sb.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.sid"), s.SID) + "\r\n")
		if s.LogonTime != 0 {
			sb.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.logontime"), filetimeToISO(s.LogonTime)) + "\r\n")
		}
		renderPackage(color, &sb, "MSV", func(b *strings.Builder) {
			for _, c := range s.MSVCreds {
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.Domain) + "\r\n")
				b.WriteString(hashLine(color, "LM", orNA(c.LMHash)) + "\r\n")
				b.WriteString(hashLine(color, "NT", orNA(c.NThash)) + "\r\n")
				b.WriteString(hashLine(color, "SHA1", orNA(c.SHAHash)) + "\r\n")
				b.WriteString(hashLine(color, "DPAPI", orNA(c.DPAPI)) + "\r\n")
			}
		})
		renderPackage(color, &sb, "WDIGEST", func(b *strings.Builder) {
			for _, c := range s.WDIGESTCreds {
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
				b.WriteString(passLine(color, c.Password, c.Raw) + "\r\n")
			}
		})
		renderPackage(color, &sb, "SSP", func(b *strings.Builder) {
			for _, c := range s.SSPCreds {
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
				b.WriteString(passLine(color, c.Password, c.Raw) + "\r\n")
			}
		})
		renderPackage(color, &sb, "LiveSSP", func(b *strings.Builder) {
			for _, c := range s.LiveSSPCreds {
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
				b.WriteString(passLine(color, c.Password, c.Raw) + "\r\n")
			}
		})
		renderPackage(color, &sb, "TSPKG", func(b *strings.Builder) {
			for _, c := range s.TSPkgCreds {
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
				b.WriteString(passLine(color, c.Password, c.Raw) + "\r\n")
			}
		})
		renderPackage(color, &sb, "Kerberos", func(b *strings.Builder) {
			for _, c := range s.KerberosCreds {
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
				if c.Password != "" {
					b.WriteString(passLine(color, c.Password, c.Raw) + "\r\n")
				}
				if c.PIN != "" {
					b.WriteString(kvLine(color, "PIN", c.PIN) + "\r\n")
				}
				if c.CardInfo != nil {
					b.WriteString(kvLine(color, "CARDINFO", "") + "\r\n")
					b.WriteString(kvLine(color, "  CardName", c.CardInfo["CardName"]) + "\r\n")
					b.WriteString(kvLine(color, "  ReaderName", c.CardInfo["ReaderName"]) + "\r\n")
					b.WriteString(kvLine(color, "  ContainerName", c.CardInfo["ContainerName"]) + "\r\n")
					b.WriteString(kvLine(color, "  CSPName", c.CardInfo["CSPName"]) + "\r\n")
				}
				if len(c.AES128) > 0 {
					b.WriteString(hashLine(color, "AES128 Key", hex.EncodeToString(c.AES128)) + "\r\n")
				}
				if len(c.AES256) > 0 {
					b.WriteString(hashLine(color, "AES256 Key", hex.EncodeToString(c.AES256)) + "\r\n")
				}
			}
		})
		renderPackage(color, &sb, "CREDMAN", func(b *strings.Builder) {
			for _, c := range s.CredmanCreds {
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
				b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
				b.WriteString(passLine(color, c.Password, c.Raw) + "\r\n")
			}
		})
		renderPackage(color, &sb, "DPAPI", func(b *strings.Builder) {
			for _, c := range s.DPAPICreds {
				b.WriteString(kvLine(color, "key_guid", c.KeyGUID) + "\r\n")
				b.WriteString(hashLine(color, "masterkey", c.MasterKey) + "\r\n")
				b.WriteString(hashLine(color, "sha1_masterkey", c.SHA1MasterKey) + "\r\n")
			}
		})
		renderPackage(color, &sb, "CloudAP", func(b *strings.Builder) {
			for _, c := range s.CloudapCreds {
				b.WriteString(kvLine(color, "cachedir", c.Cachedir) + "\r\n")
				b.WriteString(hashLine(color, "PRT", c.PRT) + "\r\n")
				b.WriteString(kvLine(color, "key_guid", c.KeyGUID) + "\r\n")
				b.WriteString(hashLine(color, "dpapi_key", c.DPAPIKey) + "\r\n")
				b.WriteString(hashLine(color, "dpapi_key_sha1", c.DPAPIKeySHA1) + "\r\n")
			}
		})
	}
	// 孤立凭证
	var orphanBlock strings.Builder
	for _, c := range res.OrphanedWDIGEST {
		renderPackage(color, &orphanBlock, "WDIGEST ["+hexLUID(c.LUID)+"]", func(b *strings.Builder) {
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
			b.WriteString(passLine(color, c.Password, nil) + "\r\n")
		})
	}
	for _, c := range res.OrphanedSSP {
		renderPackage(color, &orphanBlock, "SSP ["+hexLUID(c.LUID)+"]", func(b *strings.Builder) {
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
			b.WriteString(passLine(color, c.Password, nil) + "\r\n")
		})
	}
	for _, c := range res.OrphanedLiveSSP {
		renderPackage(color, &orphanBlock, "LiveSSP ["+hexLUID(c.LUID)+"]", func(b *strings.Builder) {
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
			b.WriteString(passLine(color, c.Password, nil) + "\r\n")
		})
	}
	for _, c := range res.OrphanedTSPkg {
		renderPackage(color, &orphanBlock, "TSPKG ["+hexLUID(c.LUID)+"]", func(b *strings.Builder) {
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
			b.WriteString(passLine(color, c.Password, nil) + "\r\n")
		})
	}
	for _, c := range res.OrphanedKerberos {
		renderPackage(color, &orphanBlock, "Kerberos ["+hexLUID(c.LUID)+"]", func(b *strings.Builder) {
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.user"), c.Username) + "\r\n")
			b.WriteString(kvLine(color, i18n.T("winhash.fs.lsa.domain2"), c.DomainName) + "\r\n")
			if c.Password != "" {
				b.WriteString(passLine(color, c.Password, nil) + "\r\n")
			}
		})
	}
	for _, c := range res.OrphanedDPAPI {
		renderPackage(color, &orphanBlock, "DPAPI ["+hexLUID(c.LUID)+"]", func(b *strings.Builder) {
			b.WriteString(kvLine(color, "key_guid", c.KeyGUID) + "\r\n")
			b.WriteString(hashLine(color, "masterkey", c.MasterKey) + "\r\n")
			b.WriteString(hashLine(color, "sha1_masterkey", c.SHA1MasterKey) + "\r\n")
		})
	}
	for _, c := range res.OrphanedCloudap {
		renderPackage(color, &orphanBlock, "CloudAP ["+hexLUID(c.LUID)+"]", func(b *strings.Builder) {
			b.WriteString(kvLine(color, "cachedir", c.Cachedir) + "\r\n")
			b.WriteString(hashLine(color, "PRT", c.PRT) + "\r\n")
			b.WriteString(kvLine(color, "key_guid", c.KeyGUID) + "\r\n")
			b.WriteString(hashLine(color, "dpapi_key", c.DPAPIKey) + "\r\n")
			b.WriteString(hashLine(color, "dpapi_key_sha1", c.DPAPIKeySHA1) + "\r\n")
		})
	}
	if orphanBlock.Len() > 0 {
		sb.WriteString("\r\n")
		sb.WriteString(styled(color, utils.StyleTitle, i18n.T("winhash.fs.lsa.orphaned")) + "\r\n")
		sb.WriteString(orphanBlock.String())
	}
	// 收集所有会话与孤立凭证的 NT 哈希作为破解目标。
	var targets []ntCrackTarget
	for _, s := range res.Sessions {
		for _, c := range s.MSVCreds {
			if c.NThash != "" {
				targets = append(targets, ntCrackTarget{user: c.Username, nt: c.NThash})
			}
		}
	}
	for _, c := range res.Orphaned {
		if c.NThash != "" {
			targets = append(targets, ntCrackTarget{user: c.Username, nt: c.NThash})
		}
	}
	return sb.String(), targets
}

// styled 按 color 开关返回带样式或不带样式的文本。
func styled(color bool, style *color.Color, s string) string {
	if !color {
		return s
	}
	return utils.Style(style, "%s", s)
}

// kvLine 生成对齐的「标签: 值」行；彩色时标签蓝色、值白色加粗。
func kvLine(color bool, label, value string) string {
	lab := utils.PadRight(label, 18)
	if !color {
		return "  " + lab + ": " + value
	}
	return "  " + utils.Style(utils.StyleInfo, "%s", lab) + ": " + utils.Style(utils.StyleBold, "%s", value)
}

// hashLine 生成哈希类字段行；彩色时值用暗色（长摘要不抢眼）。
func hashLine(color bool, label, value string) string {
	lab := utils.PadRight(label, 18)
	if !color {
		return "  " + lab + ": " + value
	}
	return "  " + utils.Style(utils.StyleInfo, "%s", lab) + ": " + utils.Style(utils.StyleDim, "%s", value)
}

// passLine 生成密码字段行；明文用绿色加粗、空密码显示暗色提示。
func passLine(color bool, password string, raw []byte) string {
	if password == "" && len(raw) > 0 {
		password = "(hex) " + hex.EncodeToString(raw)
	}
	if password == "" {
		password = i18n.T("winhash.fs.lsa.empty")
	}
	if !color {
		return "  " + utils.PadRight(i18n.T("winhash.fs.lsa.password"), 18) + ": " + password
	}
	return "  " + utils.Style(utils.StyleInfo, "%s", utils.PadRight(i18n.T("winhash.fs.lsa.password"), 18)) +
		": " + utils.Style(utils.StyleSuccess, "%s", password)
}

// renderPackage 输出一个认证包小节：包名行（绿色）后跟缩进的字段行。
func renderPackage(color bool, sb *strings.Builder, name string, body func(b *strings.Builder)) {
	var inner strings.Builder
	body(&inner)
	if inner.Len() == 0 {
		return
	}
	if color {
		sb.WriteString("  " + utils.Style(utils.StyleSuccess, "[%s]", name) + "\r\n")
	} else {
		sb.WriteString("  [" + name + "]\r\n")
	}
	for _, line := range strings.Split(strings.TrimRight(inner.String(), "\r\n"), "\r\n") {
		sb.WriteString("    " + line + "\r\n")
	}
}

// buildCrackedSection 用字典逐个校验 NT 哈希，返回命中的明文密码段。
//
// gpu 为 true 时优先尝试 CUDA 加速（可用性检查失败自动回退 CPU，
// 见 crackNTGPU 内的逐级提示）。progress 为实时进度输出目标（通常 stderr），
// nil 时不显示进度条。color 控制破解段是否带 ANSI 颜色（与报告同开关）。
func buildCrackedSection(targets []ntCrackTarget, dictPath string, gpu bool, progress io.Writer, notify func(NoticeLevel, string), color bool) string {
	// 预解码目标并按哈希去重（同一 NT 哈希只破解一次）。
	var dedup []ntCrackTarget
	seen := map[string]bool{}
	for _, t := range targets {
		if t.nt == "" || strings.Trim(t.nt, "0") == "" || seen[t.nt] {
			continue
		}
		if _, err := hex.DecodeString(t.nt); err != nil {
			continue
		}
		seen[t.nt] = true
		dedup = append(dedup, t)
	}
	if len(dedup) == 0 {
		return ""
	}

	// 实时进度条：TTY 下覆盖行刷新，非 TTY 间隔整行输出。
	prog := utils.NewProgressReporter(progress)
	stats := &crackStats{}
	start := time.Now()
	prog.Start(func(maxCols int) string {
		return crackProgressLine(start, stats, len(dedup), maxCols)
	})

	// notifyEmit 把提示输出包在进度条互斥里：先清行再打印，避免提示
	// 直接追加到进度行末尾（TTY 下进度行是 \r 刷新的，不会自动换行）。
	notifyEmit := func(level NoticeLevel, msg string) {
		prog.Emit(func() { notify(level, msg) })
	}

	var cracked map[string]string
	if gpu {
		cracked = crackNTGPU(dedup, dictPath, stats, notifyEmit)
	}
	if cracked == nil {
		cracked = crackNTCPU(dedup, dictPath, stats, notifyEmit)
	}
	prog.StopAndWait()

	// 完成汇总：字典读入、校验总数、平均速度与耗时。
	elapsed := time.Since(start).Seconds()
	read := stats.read.Load()
	tried := stats.tried.Load()
	rate := utils.HumanRate(float64(0))
	if elapsed > 0 {
		rate = utils.HumanRate(float64(tried) / elapsed)
	}
	elapsedStr := fmt.Sprintf("%.1fs", elapsed)
	readStr := utils.HumanCount(read)
	triedStr := utils.HumanCount(tried)

	if len(cracked) == 0 {
		notify(NoticeInfo, i18n.Tf("winhash.info.crack_none", len(dedup), readStr, triedStr, rate, elapsedStr))
		return ""
	}
	notify(NoticeOK, i18n.Tf("winhash.info.cracked", len(cracked), len(dedup), readStr, triedStr, rate, elapsedStr))
	var sb strings.Builder
	sb.WriteString(styled(color, utils.StyleTitle, "== "+i18n.T("winhash.fs.crack.title")+" ==") + "\r\n")
	for _, t := range dedup {
		if pw, ok := cracked[t.nt]; ok {
			sb.WriteString(crackLine(color, t, pw) + "\r\n")
		}
	}
	return sb.String()
}

// crackLine 生成一条破解结果行；彩色时用户名青色、密码绿色加粗、NT 哈希暗色。
func crackLine(color bool, t ntCrackTarget, pw string) string {
	if !color {
		if t.rid > 0 {
			return i18n.Tf("winhash.fs.crack.line", t.user, t.rid, pw, t.nt)
		}
		return i18n.Tf("winhash.fs.crack.line2", t.user, pw, t.nt)
	}
	user := utils.Style(utils.StyleBold, "%s", t.user)
	pass := utils.Style(utils.StyleSuccess, "%s", pw)
	hash := utils.Style(utils.StyleDim, "%s", t.nt)
	if t.rid > 0 {
		return i18n.Tf("winhash.fs.crack.line", user, t.rid, pass, hash)
	}
	return i18n.Tf("winhash.fs.crack.line2", user, pass, hash)
}

// crackStats 破解进度计数（并发安全）。
type crackStats struct {
	read    atomic.Int64 // 已从字典读入候选数
	tried   atomic.Int64 // 已校验候选数
	cracked atomic.Int64 // 已破解目标数
}

// crackProgressLine 生成破解进度行（含颜色，文案已国际化）。
func crackProgressLine(start time.Time, st *crackStats, total int, maxCols int) string {
	tried := st.tried.Load()
	elapsed := time.Since(start).Seconds()
	speed := float64(0)
	if elapsed > 0 {
		speed = float64(tried) / elapsed
	}
	head := i18n.Tf("winhash.progress.head",
		utils.Success("%s", i18n.Tf("winhash.progress.cracked", st.cracked.Load(), total)),
		utils.Title("%s", utils.HumanCount(st.read.Load())),
		utils.Info("%s", utils.HumanCount(tried)))
	tail := i18n.Tf("winhash.progress.tail",
		utils.Info("%s", i18n.Tf("winhash.progress.rate", utils.HumanRate(speed))),
		utils.Title("%.1fs", elapsed))
	return utils.TruncateVisible(head+" "+tail, maxCols)
}

// crackNTCPU 用 CPU 逐个校验字典中的密码（MD4），返回 NT hex -> 明文的命中表。
// 字典读取失败时返回 nil 并给出警告提示（调用方按"未命中"处理）。
func crackNTCPU(dedup []ntCrackTarget, dictPath string, st *crackStats, notify func(NoticeLevel, string)) map[string]string {
	fh, err := os.Open(dictPath)
	if err != nil {
		notify(NoticeWarn, i18n.Tf("winhash.err.wordlist", err))
		return nil
	}
	defer fh.Close()

	cracked := map[string]string{} // NT hex -> 明文
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		pw := strings.TrimRight(sc.Text(), "\r")
		if pw == "" {
			continue
		}
		st.read.Add(1)
		st.tried.Add(1)
		sum, err := NT(pw)
		if err != nil {
			continue
		}
		h := hex.EncodeToString(sum)
		if _, ok := cracked[h]; ok {
			continue // 该目标已破解
		}
		for _, t := range dedup {
			if t.nt == h {
				cracked[h] = pw
				st.cracked.Add(1)
			}
		}
	}
	return cracked
}

// gpuCallTimeout 以超时方式调用 GPU 函数：fn 在 goroutine 里执行，超过 timeout
// 未返回时视为 GPU 挂起（ok=false）。
//
// 注意：fn 若真的卡死在 GPU 调用上，其 goroutine 会留在后台占用一个线程；
// 调用方收到超时后必须放弃该设备、回退 CPU，不能再复用它。
func gpuCallTimeout(timeout time.Duration, fn func() error) (err error, ok bool) {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err, true
	case <-time.After(timeout):
		return newErr("gpu call timeout"), false
	}
}

// crackNTGPU 用 CUDA 加速逐个校验字典中的密码（NT 哈希 = MD4(UTF-16LE(pw))）。
//
// 任一前置检查不满足（未编译 / 无权限 / 无设备 / 预热失败）时返回 nil，
// 由调用方回退 CPU。返回的命中表结构同 crackNTCPU。
func crackNTGPU(dedup []ntCrackTarget, dictPath string, st *crackStats, notify func(NoticeLevel, string)) map[string]string {
	if !cuda.Compiled() {
		notify(NoticeWarn, i18n.T("winhash.gpu.not_compiled"))
		return nil
	}
	if !cuda.Privileged() {
		notify(NoticeWarn, i18n.T("winhash.gpu.needs_root"))
		return nil
	}
	dev, err := cuda.DefaultDevice()
	if err != nil {
		notify(NoticeWarn, i18n.T("winhash.gpu.no_device"))
		return nil
	}
	notify(NoticeOK, i18n.Tf("winhash.gpu.enabled", dev.Name, dev.MemoryMB))

	// 不预热：预热循环会反复 cudaMalloc/cudaMemcpy，在部分驱动/内核组合下
	// 会卡死（进度条停在 0 的主因之一），且预热对破解速度并非必需——
	// 破解本身就是连续大批量，第一批发出去同样能把频率拉起来。
	target := cuda.HashTarget{Algo: cuda.HashNTMD4, Check: ntHashBytes(dedup[0].nt)}

	// 字典模式（对齐 hashcat -a 0）：流式读入、边读边按行建索引（offs/lens），
	// 读入期间 read 实时增长，大字典进度条不会停在 0。之后每批只是切片提交
	// ——CPU 侧零逐候选处理，只有 DMA 上传，这是 --gpu 跑到 1G+ 的前提。
	fh, err := os.Open(dictPath)
	if err != nil {
		notify(NoticeWarn, i18n.Tf("winhash.err.wordlist", err))
		return nil
	}
	defer fh.Close()
	cracked := map[string]string{}

	numSlots := cuda.PipelineSlots()
	if numSlots < 1 {
		numSlots = 1
	}
	const batchSize = 1 << 20

	// slot 持有一块候选的独立 data/offs/lens（块内相对偏移）。
	// 字典按块独立建索引：每块至多 batchSize 行，offs 是块内相对字节偏移，
	// int32 足够（块 ≤ batchSize×255B），不会因整本字典超过 2GB 而溢出
	// （此前 offs 用 int32 存全局绝对偏移，字典 > 2^31 字节时 data[segStart:]
	// 越界 panic）。块数组在提交后不得复用（在飞的 GPU 批次仍引用其底层数组）。
	type slot struct {
		handle int
		data   []byte
		offs   []int32
		lens   []int32
		n      int
	}
	slots := make([]*slot, numSlots)
	slotIdx := 0
	gpuOn := true
	fallbackNoticed := false

	// relOffs 复用缓冲：每批把块内绝对偏移换算成相对本批 data 起点的偏移。
	relOffs := make([]int32, batchSize)

	// collect 收指定槽位的结果：命中下标 idx 是块内下标，用 s.data/s.offs/s.lens
	// 直接取回明文。VerifyHashEnd 等待该批 GPU 内核结束；若 GPU 挂起（内核
	// 不返回）会一直卡住，加超时保护：超时后该批回退 CPU 并停用 GPU。
	collect := func(s *slot) {
		if s == nil {
			return
		}
		var idx int
		var verr error
		if _, ok := gpuCallTimeout(5*time.Second, func() error {
			var e error
			idx, e = cuda.VerifyHashEnd(s.handle, dev.Index)
			return e
		}); !ok {
			// GPU 挂起：该批候选全部未校验，回退 CPU 兜底，不能丢候选。
			gpuOn = false
			if !fallbackNoticed {
				fallbackNoticed = true
				notify(NoticeWarn, i18n.T("winhash.gpu.timeout"))
			}
			tmp := make([]string, 0, s.n)
			for i := 0; i < s.n; i++ {
				tmp = append(tmp, string(s.data[s.offs[i]:s.offs[i]+s.lens[i]]))
			}
			cpuCheckBatch(cracked, dedup, tmp, st)
			return
		}
		if verr != nil {
			// GPU 出错：这批候选全部未校验，回退 CPU 兜底，不能丢候选。
			gpuOn = false
			if !fallbackNoticed {
				fallbackNoticed = true
				notify(NoticeWarn, i18n.Tf("winhash.gpu.runtime_error", verr))
			}
			tmp := make([]string, 0, s.n)
			for i := 0; i < s.n; i++ {
				tmp = append(tmp, string(s.data[s.offs[i]:s.offs[i]+s.lens[i]]))
			}
			cpuCheckBatch(cracked, dedup, tmp, st)
			return
		}
		if idx < 0 {
			return
		}
		// GPU 命中：用 CPU 参考实现复核（与 CPU 路径共用 NT() 保持结果一致）。
		pw := string(s.data[s.offs[idx] : s.offs[idx]+s.lens[idx]])
		if sum, err := NT(pw); err == nil {
			h := hex.EncodeToString(sum)
			for _, t := range dedup {
				if t.nt == h {
					cracked[h] = pw
					st.cracked.Add(1)
				}
			}
		}
	}
	collectAll := func() {
		for _, s := range slots {
			collect(s)
		}
		slots = make([]*slot, numSlots)
		slotIdx = 0
	}

	// flushBlock 把一整块候选提交到 GPU（或回退 CPU）。
	// data 是块内连续字节区（行间无分隔符），offs/lens 为块内相对偏移，
	// 内核按 offs/lens 精确取用。块在提交后不再复用其底层数组。
	flushBlock := func(data []byte, offs, lens []int32) {
		n := len(offs)
		if n == 0 {
			return
		}
		if !gpuOn {
			tmp := make([]string, 0, n)
			for i := 0; i < n; i++ {
				tmp = append(tmp, string(data[offs[i]:offs[i]+lens[i]]))
			}
			cpuCheckBatch(cracked, dedup, tmp, st)
			return
		}
		segStart := offs[0]
		segEnd := offs[n-1] + lens[n-1]
		for i := 0; i < n; i++ {
			relOffs[i] = offs[i] - segStart
		}
		// 环满先收最老的槽位，腾出位置再提交新批。
		if slots[slotIdx] != nil {
			collect(slots[slotIdx])
			slots[slotIdx] = nil
		}
		var h int
		if err, ok := gpuCallTimeout(5*time.Second, func() error {
			var e error
			h, e = cuda.VerifyHashPreparedAsync(target, data[segStart:segEnd], relOffs[:n], lens, dev.Index)
			return e
		}); !ok || err != nil {
			gpuOn = false
			if !fallbackNoticed {
				fallbackNoticed = true
				if !ok {
					notify(NoticeWarn, i18n.T("winhash.gpu.timeout"))
				} else {
					notify(NoticeWarn, i18n.Tf("winhash.gpu.runtime_error", err))
				}
			}
			tmp := make([]string, 0, n)
			for i := 0; i < n; i++ {
				tmp = append(tmp, string(data[offs[i]:offs[i]+lens[i]]))
			}
			cpuCheckBatch(cracked, dedup, tmp, st)
		} else {
			slots[slotIdx] = &slot{handle: h, data: data, offs: offs, lens: lens, n: n}
			slotIdx = (slotIdx + 1) % numSlots
			// 提交即计入已校验：GPU 在飞期间进度/速度实时反映，
			// 不必等收结果（收结果只负责命中与错误回退）。
			st.tried.Add(int64(n))
		}
	}

	// 字典模式（对齐 hashcat -a 0）：流式读入，按块独立建索引并边读边提交。
	// 每攒满 batchSize 行就 flushBlock 一整块——tried 与速度随读入实时增长，
	// 大字典不会停在「校验 0 | 0次/秒」。每块用全新数组（在飞批次仍引用
	// 其底层数组，不能复用被覆盖），块内偏移 int32 安全，不受字典总大小限制。
	var unfit []string // 超长行（超过 GPU 缓冲上限），读完统一 CPU 校验
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	blockData := make([]byte, 0, 1<<20)
	blockOffs := make([]int32, 0, batchSize)
	blockLens := make([]int32, 0, batchSize)
	flushCurrent := func() {
		flushBlock(blockData, blockOffs, blockLens)
		blockData = make([]byte, 0, 1<<20)
		blockOffs = make([]int32, 0, batchSize)
		blockLens = make([]int32, 0, batchSize)
	}
	for sc.Scan() {
		line := sc.Bytes()
		// 去掉行尾 \r（CRLF 字典）
		if n := len(line); n > 0 && line[n-1] == '\r' {
			line = line[:n-1]
		}
		if len(line) == 0 {
			continue
		}
		if len(line) > cuda.MaxPasswordLen {
			unfit = append(unfit, string(line))
			st.read.Add(1)
			continue
		}
		blockOffs = append(blockOffs, int32(len(blockData)))
		blockLens = append(blockLens, int32(len(line)))
		blockData = append(blockData, line...)
		st.read.Add(1)
		if len(blockOffs) >= batchSize {
			flushCurrent()
		}
	}
	// 超长行（超过 GPU 缓冲上限）在主机校验。
	if len(unfit) > 0 {
		cpuCheckBatch(cracked, dedup, unfit, st)
	}
	flushCurrent() // 收尾：余下不足一批的候选
	collectAll()   // 收尾：把仍在飞的批次都收回来
	return cracked
}

// indexDictStream 流式读入字典并边读边按行建索引（对齐 hashcat -a 0）：
// 每读完一行立即更新 st.read，进度条实时反映读入进度，大字典不会停在 0。
//
// 返回 data（连续的行字节区，行间无分隔符）、offs/lens（相对 data 起点，
// 供 GPU 按批切片提交）与超长行 unfit（超过 GPU 缓冲上限，主机校验）。
// st 可为 nil（仅构建索引、不更新进度）。
func indexDictStream(r io.Reader, st *crackStats) (data []byte, offs, lens []int32, unfit []string) {
	data = make([]byte, 0, 1<<20) // 先按 1MB 起步，append 自动扩容
	offs = make([]int32, 0, 1<<16)
	lens = make([]int32, 0, 1<<16)

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	// 边读边处理：Scanner 逐行已经够快（实测 120M+ 行/秒），
	// 关键是大字典读入期间 read 要实时增长，而不是全部读完才一次加。
	for sc.Scan() {
		line := sc.Bytes()
		// 去掉行尾 \r（CRLF 字典）
		if n := len(line); n > 0 && line[n-1] == '\r' {
			line = line[:n-1]
		}
		if len(line) == 0 {
			continue
		}
		if len(line) > cuda.MaxPasswordLen {
			unfit = append(unfit, string(line))
		} else {
			offs = append(offs, int32(len(data)))
			lens = append(lens, int32(len(line)))
			data = append(data, line...)
		}
		if st != nil {
			st.read.Add(1)
		}
	}
	return data, offs, lens, unfit
}

// indexDictLines 并行扫描整块字典，按行建立索引（offs/lens 相对 dict 起点，
// lens 不含行尾 \n/\r，空行跳过）。返回超长行（超过 GPU 缓冲上限）的明文，
// 由调用方在主机校验。
func indexDictLines(dict []byte) (offs, lens []int32, unfit []string) {
	if len(dict) == 0 {
		return nil, nil, nil
	}
	// 分块：每块起点对齐到行边界（\n 之后），块与块之间不重叠、不丢行。
	chunks := runtime.NumCPU()
	if chunks > 16 {
		chunks = 16
	}
	if chunks < 1 {
		chunks = 1
	}
	chunkSize := (len(dict) + chunks - 1) / chunks
	starts := make([]int, chunks+1)
	for i := 1; i < chunks; i++ {
		s := i * chunkSize
		if s >= len(dict) {
			// 字典比块还短：后续块全部为空，边界直接取末尾。
			for j := i; j <= chunks; j++ {
				starts[j] = len(dict)
			}
			break
		}
		nl := bytes.IndexByte(dict[s:], '\n')
		if nl < 0 {
			// 从该处到末尾都没有换行（字典尾部无 \n 收尾），
			// 当前块覆盖到末尾，后续块为空。
			starts[i] = len(dict)
			for j := i + 1; j <= chunks; j++ {
				starts[j] = len(dict)
			}
			break
		}
		starts[i] = s + nl + 1
	}
	// 若未 break（正常全 \n 结尾），补上最后一块的末尾边界。
	if starts[chunks] == 0 {
		starts[chunks] = len(dict)
	}

	type res struct {
		offs  []int32
		lens  []int32
		unfit []string
	}
	reses := make([]res, chunks)
	var wg sync.WaitGroup
	for c := 0; c < chunks; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			lo := starts[c]
			hi := starts[c+1]
			seg := dict[lo:hi]
			capHint := len(seg)/2 + 1
			ro := make([]int32, 0, capHint)
			rl := make([]int32, 0, capHint)
			var ru []string
			pos := 0
			for pos < len(seg) {
				nl := bytes.IndexByte(seg[pos:], '\n')
				if nl < 0 {
					break
				}
				line := seg[pos : pos+nl]
				// 去掉行尾 \r（CRLF 字典）
				if n := len(line); n > 0 && line[n-1] == '\r' {
					line = line[:n-1]
				}
				if len(line) == 0 {
					pos += nl + 1
					continue
				}
				if len(line) > cuda.MaxPasswordLen {
					ru = append(ru, string(line))
				} else {
					ro = append(ro, int32(lo+pos))
					rl = append(rl, int32(len(line)))
				}
				pos += nl + 1
			}
			reses[c] = res{ro, rl, ru}
		}(c)
	}
	wg.Wait()

	// 合并（offs 已是绝对偏移，直接按块顺序拼接）。
	total := 0
	for c := 0; c < chunks; c++ {
		total += len(reses[c].offs)
	}
	offs = make([]int32, 0, total)
	lens = make([]int32, 0, total)
	for c := 0; c < chunks; c++ {
		offs = append(offs, reses[c].offs...)
		lens = append(lens, reses[c].lens...)
		unfit = append(unfit, reses[c].unfit...)
	}
	return offs, lens, unfit
}

// cpuCheckBatch 对一批候选逐个做 CPU 校验并记录命中（供 GPU 兜底/并行使用）。
func cpuCheckBatch(cracked map[string]string, dedup []ntCrackTarget, pws []string, st *crackStats) {
	for _, pw := range pws {
		st.tried.Add(1)
		sum, err := NT(pw)
		if err != nil {
			continue
		}
		h := hex.EncodeToString(sum)
		if _, ok := cracked[h]; ok {
			continue
		}
		for _, t := range dedup {
			if t.nt == h {
				cracked[h] = pw
				st.cracked.Add(1)
			}
		}
	}
}

// ntHashBytes 把 NT 哈希 hex 字符串解码为 16 字节；失败时返回 nil。
func ntHashBytes(hexStr string) []byte {
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 16 {
		return nil
	}
	return b
}

// hexLUID 以十六进制格式化 LUID（对齐 pypykatz 的 [%x]）。
func hexLUID(luid uint64) string {
	return fmt.Sprintf("%x", luid)
}

// filetimeToISO 将 FILETIME（100ns 间隔，1601-01-01 起）转为 ISO 8601（UTC）。
// 对齐 pypykatz 的 filetime_to_dt（浮点转秒，微秒四舍五入）。
func filetimeToISO(ft uint64) string {
	const epochAsFiletime = 116444736000000000 // 1970-01-01 作为 FILETIME
	diff := int64(ft) - epochAsFiletime
	// 每 10 个 100ns 单位 = 1µs；round 对齐 python 浮点除法的舍入行为。
	micros := (diff + 5) / 10 // 四舍五入到最近的微秒
	sec := micros / 1e6
	µs := micros % 1e6
	t := time.Unix(sec, µs*1000).UTC()
	return t.Format("2006-01-02T15:04:05.000000-07:00")
}

// orNA 空值显示为 NA（对齐 pypykatz 输出）。
func orNA(s string) string {
	if s == "" || strings.Trim(s, "0") == "" {
		return "NA"
	}
	return s
}

var _ = utils.Dim // 保持 utils 导入（future 报告配色）
