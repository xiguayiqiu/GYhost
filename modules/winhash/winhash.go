// Package winhash 的模块声明与命令行入口。
//
// 用法: gyhost winhash (-p [密码] | -i [密码列表]) [选项...]
//
// 输出约定：结果走 stdout（彩色，每行 "类型 = 值"），提示与统计走 stderr；
// 指定 -o 时结果写入文件（每行 "类型:值"），stdout 保持干净。
package winhash

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gyhost/internal/i18n"
	"gyhost/internal/module"
)

// Module winhash 模块。
type Module struct{}

// New 创建 winhash 模块。
func New() module.Module { return &Module{} }

// Name 模块名。
func (m *Module) Name() string { return "winhash" }

// Summary 模块简介（已国际化）。
func (m *Module) Summary() string { return i18n.T("winhash.summary") }

// Group 模块在帮助信息中的分组（已国际化）。
func (m *Module) Group() string { return i18n.T("winhash.group") }

// Usage 模块用法说明（已国际化）。
func (m *Module) Usage() string {
	return strings.TrimSpace(i18n.T("winhash.usage"))
}

// HashType 是 winhash 支持的哈希类型标识。
type HashType int

// 哈希类型常量。
const (
	HashLM HashType = iota
	HashNT
	HashNTLMv2
	HashDCC
	HashDCC2
	HashNetNTLMv2
)

// typeNames 哈希类型的显示名（协议名，保持原样不国际化）。
var typeNames = map[HashType]string{
	HashLM:        "LM",
	HashNT:        "NT",
	HashNTLMv2:    "NTLMv2",
	HashDCC:       "DCC",
	HashDCC2:      "DCC2",
	HashNetNTLMv2: "NetNTLMv2",
}

// String 哈希类型的显示名。
func (t HashType) String() string { return typeNames[t] }

// parseHashType 解析类型字符串（大小写不敏感）；无法识别时返回 false。
func parseHashType(s string) (HashType, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "lm":
		return HashLM, true
	case "nt":
		return HashNT, true
	case "ntlmv2":
		return HashNTLMv2, true
	case "dcc":
		return HashDCC, true
	case "dcc2":
		return HashDCC2, true
	case "netntlmv2":
		return HashNetNTLMv2, true
	default:
		return 0, false
	}
}

// selectedTypes 是选中的哈希类型集合（保持用户指定的输出顺序）。
type selectedTypes struct {
	order []HashType
	set   map[HashType]bool
}

// has 判断类型是否被选中。
func (s selectedTypes) has(t HashType) bool { return s.set[t] }

// parseSelectedTypes 把 -t 参数解析为类型集合；未指定时默认 lm,nt。
func parseSelectedTypes(types typeList) (selectedTypes, error) {
	sel := selectedTypes{set: map[HashType]bool{}}
	if len(types) == 0 {
		sel.set[HashLM] = true
		sel.set[HashNT] = true
		sel.order = []HashType{HashLM, HashNT}
		return sel, nil
	}
	for _, raw := range types {
		t, ok := parseHashType(raw)
		if !ok {
			return selectedTypes{}, errors.New(i18n.Tf("winhash.err.types", raw))
		}
		if !sel.set[t] {
			sel.set[t] = true
			sel.order = append(sel.order, t)
		}
	}
	return sel, nil
}

// validatePrereqs 校验选中类型的前置参数是否齐备。
func validatePrereqs(sel selectedTypes, user, domain, challenge, blob string) error {
	if (sel.has(HashDCC) || sel.has(HashDCC2)) && user == "" {
		return errors.New(i18n.Tf("winhash.err.need_user", "DCC/DCC2"))
	}
	if (sel.has(HashNTLMv2) || sel.has(HashNetNTLMv2)) && (user == "" || domain == "") {
		return errors.New(i18n.Tf("winhash.err.need_user_domain", "NTLMv2/NetNTLMv2"))
	}
	if sel.has(HashNetNTLMv2) && (challenge == "" || blob == "") {
		return errors.New(i18n.Tf("winhash.err.need_challenge", "NetNTLMv2"))
	}
	return nil
}

// Row 是一条计算结果。
type Row struct {
	Password string // 密码
	Type     string // 哈希类型显示名（LM/NT/NTLMv2/DCC/DCC2/NetNTLMv2）
	Value    string // 值；NetNTLMv2 为完整的 hashcat -m 5600 / Responder 格式行
}

// computeRow 计算单个哈希类型的一行结果。
func computeRow(t HashType, pwd, user, domain, challenge, blob string, iterations int) (Row, error) {
	switch t {
	case HashLM:
		h, err := LM(pwd)
		if err != nil {
			return Row{}, err
		}
		return Row{Password: pwd, Type: t.String(), Value: hex.EncodeToString(h)}, nil
	case HashNT:
		h, err := NT(pwd)
		if err != nil {
			return Row{}, err
		}
		return Row{Password: pwd, Type: t.String(), Value: hex.EncodeToString(h)}, nil
	case HashNTLMv2:
		h, err := NTLMV2Key(user, domain, pwd)
		if err != nil {
			return Row{}, err
		}
		return Row{Password: pwd, Type: t.String(), Value: hex.EncodeToString(h)}, nil
	case HashDCC:
		h, err := DCC1(user, pwd)
		if err != nil {
			return Row{}, err
		}
		return Row{Password: pwd, Type: t.String(), Value: hex.EncodeToString(h)}, nil
	case HashDCC2:
		h, err := DCC2(user, pwd, iterations)
		if err != nil {
			return Row{}, err
		}
		return Row{Password: pwd, Type: t.String(), Value: hex.EncodeToString(h)}, nil
	case HashNetNTLMv2:
		h, err := NetNTLMV2(user, pwd, domain, challenge, blob)
		if err != nil {
			return Row{}, err
		}
		value := fmt.Sprintf("%s::%s:%s:%s:%s", user, domain, challenge, hex.EncodeToString(h), blob)
		return Row{Password: pwd, Type: t.String(), Value: value}, nil
	default:
		return Row{}, errors.New(i18n.Tf("winhash.err.types", t.String()))
	}
}

// computeRows 计算一个密码的选定哈希。
//
// 返回结果行，以及逐行失败警告——某个类型计算失败（如 LM 遇非 ASCII
// 密码）不影响其余类型的结果。
func computeRows(pwd string, sel selectedTypes, user, domain, challenge, blob string, iterations int) (rows []Row, warns []string) {
	for _, t := range sel.order {
		row, err := computeRow(t, pwd, user, domain, challenge, blob, iterations)
		if err != nil {
			warns = append(warns, i18n.Tf("winhash.warn.type", pwd, t.String(), err))
			continue
		}
		rows = append(rows, row)
	}
	return rows, warns
}

// collectPasswords 汇总 -p 内联密码与 -i 列表文件中的密码。
//
// 保持出现顺序并去重；空密码（内联或文件空行）一律忽略。
func collectPasswords(inline passwordList, path string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}

	for _, p := range inline {
		add(p)
	}

	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.open_input"), err)
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		count := 0
		for scanner.Scan() {
			// 只去掉行尾 \r（兼容 Windows 换行），保留密码内部的空白
			line := strings.TrimRight(scanner.Text(), "\r")
			if strings.TrimSpace(line) == "" {
				continue
			}
			count++
			add(line)
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.read_input"), err)
		}
		if count == 0 {
			return nil, errors.New(i18n.Tf("winhash.err.empty_file", path))
		}
	}
	return out, nil
}

// Run 执行 winhash 模块。
//
// 三种模式：
//   - 哈希计算（默认）：-p/-i 指定密码，-t 指定类型（lm/nt/...）
//   - 解密操作：首个参数为 gppass / vnc / ofscan 时进入解密子命令
//   - 取证提取：首个参数为 sam / lsa 时从取证文件提取凭证
func (m *Module) Run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "gppass", "vnc", "ofscan":
			return m.runDecrypt(args)
		case "sam", "lsa":
			return m.runForensics(args)
		case "help":
			fmt.Println(m.Usage())
			return nil
		}
	}
	return m.runHash(args)
}

// runHash 解析参数并计算哈希。
func (m *Module) runHash(args []string) error {
	fs := flag.NewFlagSet("gyhost winhash", flag.ContinueOnError)
	fs.SetOutput(new(strings.Builder)) // 由本模块自行输出提示，避免重复打印

	var (
		passwords  passwordList
		input      string
		user       string
		domain     string
		challenge  string
		blob       string
		iterations int
		types      typeList
		output     string
		quiet      bool
	)
	fs.Var(&passwords, "p", i18n.T("winhash.flag.pass"))
	fs.Var(&passwords, "pass", i18n.T("winhash.flag.pass"))
	fs.StringVar(&input, "i", "", i18n.T("winhash.flag.input"))
	fs.StringVar(&input, "input", "", i18n.T("winhash.flag.input"))
	fs.StringVar(&user, "u", "", i18n.T("winhash.flag.user"))
	fs.StringVar(&user, "user", "", i18n.T("winhash.flag.user"))
	fs.StringVar(&domain, "d", "", i18n.T("winhash.flag.domain"))
	fs.StringVar(&domain, "domain", "", i18n.T("winhash.flag.domain"))
	fs.StringVar(&challenge, "c", "", i18n.T("winhash.flag.challenge"))
	fs.StringVar(&challenge, "challenge", "", i18n.T("winhash.flag.challenge"))
	fs.StringVar(&blob, "b", "", i18n.T("winhash.flag.blob"))
	fs.StringVar(&blob, "blob", "", i18n.T("winhash.flag.blob"))
	fs.IntVar(&iterations, "e", 10240, i18n.T("winhash.flag.iterations"))
	fs.IntVar(&iterations, "iterations", 10240, i18n.T("winhash.flag.iterations"))
	fs.Var(&types, "t", i18n.T("winhash.flag.types"))
	fs.Var(&types, "types", i18n.T("winhash.flag.types"))
	fs.StringVar(&output, "o", "", i18n.T("winhash.flag.out"))
	fs.StringVar(&output, "out", "", i18n.T("winhash.flag.out"))
	fs.BoolVar(&quiet, "q", false, i18n.T("winhash.flag.quiet"))
	fs.BoolVar(&quiet, "quiet", false, i18n.T("winhash.flag.quiet"))
	fs.Usage = func() { fmt.Println(m.Usage()) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Println(m.Usage())
			return nil
		}
		return err
	}

	if len(passwords) == 0 && input == "" {
		fmt.Println(m.Usage())
		return errors.New(i18n.T("winhash.err.missing_args"))
	}
	if iterations < 1 {
		return errors.New(i18n.Tf("winhash.err.iterations", iterations))
	}

	sel, err := parseSelectedTypes(types)
	if err != nil {
		return err
	}
	if err := validatePrereqs(sel, user, domain, challenge, blob); err != nil {
		return err
	}

	// 挑战值与 Blob 必须是合法十六进制：配置错误应当尽早报出，
	// 而不是等逐个密码计算时才失败
	if sel.has(HashNetNTLMv2) {
		if _, err := hex.DecodeString(challenge); err != nil {
			return fmt.Errorf("%s: %s", i18n.T("winhash.err.bad_hex"), challenge)
		}
		if _, err := hex.DecodeString(blob); err != nil {
			return fmt.Errorf("%s: %s", i18n.T("winhash.err.bad_hex"), blob)
		}
	}

	pwds, err := collectPasswords(passwords, input)
	if err != nil {
		return err
	}

	var notice io.Writer = os.Stderr
	if quiet {
		notice = nil
	}
	notify := noticePrinter(notice)

	var fh *os.File
	if output != "" {
		fh, err = os.Create(output)
		if err != nil {
			return errors.New(i18n.Tf("winhash.err.create_out", err))
		}
	}

	total := 0
	for _, pwd := range pwds {
		rows, warns := computeRows(pwd, sel, user, domain, challenge, blob, iterations)
		for _, wmsg := range warns {
			notify(NoticeWarn, wmsg)
		}
		for _, r := range rows {
			if fh != nil {
				writeRow(fh, r)
			} else {
				printRow(os.Stdout, r)
			}
			total++
		}
	}

	if fh != nil {
		if err := fh.Close(); err != nil {
			return errors.New(i18n.Tf("winhash.err.write_out", err))
		}
		notify(NoticeOK, i18n.Tf("winhash.info.saved", total, output))
		return nil
	}
	notify(NoticeInfo, i18n.Tf("winhash.info.total", total))
	return nil
}

// passwordList 是 -p 参数的取值类型：可重复指定。
//
// 注意：密码不做逗号拆分（密码本身可能含逗号），只按出现顺序去重。
//
//	-p a -p b   /   -p password
type passwordList []string

// String 实现 flag.Value，用于回显当前取值。
func (l *passwordList) String() string { return strings.Join(*l, ",") }

// Set 实现 flag.Value，追加一个参数值。
func (l *passwordList) Set(v string) error {
	for _, existing := range *l {
		if existing == v {
			return nil
		}
	}
	*l = append(*l, v)
	return nil
}

// typeList 是 -t 参数的取值类型：同时支持逗号分隔与重复指定，并自动去重。
//
//	-t lm,nt   /   -t lm -t nt
type typeList []string

// String 实现 flag.Value，用于回显当前取值。
func (l *typeList) String() string { return strings.Join(*l, ",") }

// Set 实现 flag.Value，追加一个参数值（内部按逗号拆分）。
func (l *typeList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		dup := false
		for _, existing := range *l {
			if existing == name {
				dup = true
				break
			}
		}
		if !dup {
			*l = append(*l, name)
		}
	}
	return nil
}

// runDecrypt 执行解密操作子命令（gppass / vnc / ofscan）。
//
// 用法（与 pypykatz 的 crypto 子命令一致）：
//
//	gyhost winhash gppass <base64密文>       # Group Policy 密码
//	gyhost winhash vnc <十六进制密文>        # VNC 密码
//	gyhost winhash ofscan <加密串|文件路径>  # TrendMicro OfficeScan 配置
//
// 均支持 -o 写文件与 -q 静默。
//
// 注意：这里不直接用 flag 包——Go 的 flag 一旦遇到位置参数就停止解析后续
// 开关，而解密操作的目标（加密串）是位置参数，用户习惯把它写在 -o 之前。
// 因此手动扫描参数：-o/-q 任意位置，其余按出现顺序收集为位置参数。
func (m *Module) runDecrypt(args []string) error {
	op := args[0]
	posArgs, output, quiet := parseDecryptFlags(args[1:])

	if len(posArgs) != 1 {
		fmt.Println(m.Usage())
		return errors.New(i18n.Tf("winhash.err.op_missing", op))
	}
	target := posArgs[0]

	var lines []string
	switch op {
	case "gppass":
		value, err := GPPassword(target)
		if err != nil {
			return err
		}
		lines = []string{value}
	case "vnc":
		value, err := VNCDecrypt(target)
		if err != nil {
			return err
		}
		lines = []string{value}
	case "ofscan":
		results, err := OfscanDecryptData(target)
		if err != nil {
			return err
		}
		lines = make([]string, 0, len(results))
		for _, r := range results {
			lines = append(lines, fmt.Sprintf("%s: %s", r.Name, r.Value))
		}
	default:
		return errors.New(i18n.Tf("winhash.err.op_unknown", op))
	}

	var notice io.Writer = os.Stderr
	if quiet {
		notice = nil
	}
	notify := noticePrinter(notice)

	if output != "" {
		fh, err := os.Create(output)
		if err != nil {
			return errors.New(i18n.Tf("winhash.err.create_out", err))
		}
		for _, l := range lines {
			if _, err := fmt.Fprintln(fh, l); err != nil {
				fh.Close()
				return errors.New(i18n.Tf("winhash.err.write_out", err))
			}
		}
		if err := fh.Close(); err != nil {
			return errors.New(i18n.Tf("winhash.err.write_out", err))
		}
		notify(NoticeOK, i18n.Tf("winhash.info.dec_saved", len(lines), output))
		return nil
	}

	for _, l := range lines {
		fmt.Println(l)
	}
	notify(NoticeInfo, i18n.Tf("winhash.info.dec_total", len(lines)))
	return nil
}

// parseDecryptFlags 手动解析解密操作的参数。
//
// 返回位置参数列表、-o 输出文件与 -q 静默开关。支持：
//
//	-o x / --out x / -out x    输出文件（-o=value 形式亦可）
//	-q / --quiet / -quiet      静默
//
// 其余参数按出现顺序收集为位置参数（目标是加密串/文件路径）。
func parseDecryptFlags(args []string) (pos []string, output string, quiet bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-o" || a == "--out" || a == "-out":
			if i+1 < len(args) {
				output = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "-o=") || strings.HasPrefix(a, "--out=") || strings.HasPrefix(a, "-out="):
			output = strings.SplitN(a, "=", 2)[1]
		case a == "-q" || a == "--quiet" || a == "-quiet":
			quiet = true
		default:
			pos = append(pos, a)
		}
	}
	return pos, output, quiet
}
