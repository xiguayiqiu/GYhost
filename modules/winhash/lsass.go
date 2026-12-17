// Package winhash 的 LSASS 内存转储凭证提取（对齐 pypykatz 的 lsadecryptor）。
//
// 参考实现：pypykatz/pypykatz/lsadecryptor（lsa_decryptor_nt6.py、packages/msv）、
// commons/common.py（GenericReader）与 minidump 库。流程：
//  1. 解析 minidump，在 lsasrv.dll 内找 LSA 签名定位加密密钥（IV/DES/AES）
//  2. 在 lsasrv.dll 内找 MSV 签名定位 logon session 链表
//  3. 遍历 session 与凭证，用 LSA 密钥解密出 NT/LM/SHA1/DPAPI
//
// 模板按 buildnumber 选择（与参考实现一致）。
package winhash

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"gyhost/internal/i18n"
	"gyhost/internal/mdmp"
)

// ---- 模板常量 ----

// lsaX64Template 是 x64 LSA 模板（buildnumber 19045 命中 x64-6）。
type lsaX64Template struct {
	signature         []byte
	ivLen             int
	offsetToIVPtr     int
	offsetToDESKeyPtr int
	offsetToAESKeyPtr int
}

var lsaX64Templates = []lsaX64Template{
	// x64-1
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x44, 0x8b, 0x4c, 0x24, 0x48, 0x48, 0x8b, 0x0d}, 16, 63, -69, 25},
	// x64-2
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x44, 0x8b, 0x4c, 0x24, 0x48, 0x48, 0x8b, 0x0d}, 16, 59, -61, 25},
	// x64-3
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8b, 0x0d}, 16, 62, -70, 23},
	// x64-4
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8b, 0x0d}, 16, 62, -70, 23},
	// x64-5
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x48, 0x8d, 0x45, 0xe0, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8d, 0x15}, 16, 61, -73, 16},
	// x64-6（Win10 1809..Win11 之前）
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x48, 0x8d, 0x45, 0xe0, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8d, 0x15}, 16, 67, -89, 16},
	// x64-7
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8b, 0x0d}, 16, 58, -62, 23},
	// x64-8 / x64-9
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x48, 0x8d, 0x45, 0xe0, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8d, 0x15}, 16, 58, -89, 16},
	{[]byte{0x83, 0x64, 0x24, 0x30, 0x00, 0x48, 0x8d, 0x45, 0xe0, 0x44, 0x8b, 0x4d, 0xd8, 0x48, 0x8d, 0x15}, 16, 71, -89, 16},
}

// msvTemplate 是 MSV 包模板。
type msvTemplate struct {
	signature        []byte
	firstEntryOffset int
	offset2          int
}

// msvX64Template 按 buildnumber 选择 MSV 模板（仅 x64，与参考实现一致）。
func msvX64Template(build uint32) msvTemplate {
	switch {
	case build >= 20348: // WIN_11_2022（20348）
		return msvTemplate{[]byte{0x45, 0x89, 0x34, 0x24, 0x4c, 0x8b, 0xff, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74}, 24, -4}
	case build >= 18362: // WIN_10_1903
		return msvTemplate{[]byte{0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74}, 23, -4}
	case build >= 17134: // WIN_10_1803
		return msvTemplate{[]byte{0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc9, 0x74}, 23, -4}
	case build >= 15063: // WIN_10_1703
		return msvTemplate{[]byte{0x33, 0xff, 0x45, 0x89, 0x37, 0x48, 0x8b, 0xf3, 0x45, 0x85, 0xc9, 0x74}, 23, -4}
	case build >= 10240: // WIN_10_1507
		return msvTemplate{[]byte{0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74}, 16, -4}
	case build >= 9600: // WIN_BLUE
		return msvTemplate{[]byte{0x8b, 0xde, 0x48, 0x8d, 0x0c, 0x5b, 0x48, 0xc1, 0xe1, 0x05, 0x48, 0x8d, 0x05}, 36, -6}
	case build >= 9200: // WIN_8
		return msvTemplate{[]byte{0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74}, 16, -4}
	default: // Win7 及更早
		return msvTemplate{[]byte{0x33, 0xf6, 0x45, 0x89, 0x2f, 0x4c, 0x8b, 0xf3, 0x85, 0xff, 0x0f, 0x84}, 19, -4}
	}
}

// msvX64TemplatesAll 全部 x64 MSV 模板（build 未知时暴力尝试）。
var msvX64TemplatesAll = []msvTemplate{
	{[]byte{0x45, 0x89, 0x34, 0x24, 0x4c, 0x8b, 0xff, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74}, 24, -4}, // Win11 2022+
	{[]byte{0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74}, 23, -4},       // Win10 1903+
	{[]byte{0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc9, 0x74}, 23, -4},       // Win10 1803
	{[]byte{0x33, 0xff, 0x45, 0x89, 0x37, 0x48, 0x8b, 0xf3, 0x45, 0x85, 0xc9, 0x74}, 23, -4},       // Win10 1703
	{[]byte{0x33, 0xff, 0x41, 0x89, 0x37, 0x4c, 0x8b, 0xf3, 0x45, 0x85, 0xc0, 0x74}, 16, -4},       // Win10 1507 / Win8
	{[]byte{0x8b, 0xde, 0x48, 0x8d, 0x0c, 0x5b, 0x48, 0xc1, 0xe1, 0x05, 0x48, 0x8d, 0x05}, 36, -6}, // Win8.1
	{[]byte{0x33, 0xf6, 0x45, 0x89, 0x2f, 0x4c, 0x8b, 0xf3, 0x85, 0xff, 0x0f, 0x84}, 19, -4},       // Win7
}

// ---- 内存读取 ----

// procMem 是 LSASS 解析所需的最小内存读取接口。
//
// 具体来源（minidump 文件、Windows 活动进程、物理内存镜像）各自实现：
// 统一提供按虚拟地址（VA）读取、模块内模式搜索、系统元数据。
type procMem interface {
	ReadAt(addr uint64, length int) ([]byte, bool)
	ReadUintAt(addr uint64) (uint64, bool)
	SearchInModule(name string, pattern []byte) (int64, error)
	BuildNumber() uint32
	ArchAMD64() bool
}

// lsassReader 包装内存来源，提供与 pypykatz BufferedReader/GenericReader
// 一致的读取语义（X64 指针 8 字节）。
//
// buf 非空时进入"内存缓冲"模式（从 0 起按字节索引），用于解析解密后的
// 凭证结构（对齐 GenericReader）。
type lsassReader struct {
	md  procMem
	buf []byte // 内存缓冲模式下的数据
	x64 bool
	pos uint64
}

func newLsassReader(md procMem) *lsassReader {
	return &lsassReader{md: md, x64: md.ArchAMD64()}
}

func (r *lsassReader) move(addr uint64) bool {
	r.pos = addr
	return true
}

func (r *lsassReader) tell() uint64 { return r.pos }

func (r *lsassReader) align(alignment int) {
	if alignment == 0 {
		alignment = 8
		if !r.x64 {
			alignment = 4
		}
	}
	off := r.pos % uint64(alignment)
	if off == 0 {
		return
	}
	r.pos += uint64(alignment) - off
}

func (r *lsassReader) read(n int) ([]byte, bool) {
	if r.buf != nil {
		if r.pos+uint64(n) > uint64(len(r.buf)) {
			return nil, false
		}
		data := r.buf[r.pos : r.pos+uint64(n)]
		r.pos += uint64(n)
		return data, true
	}
	data, ok := r.md.ReadAt(r.pos, n)
	if !ok {
		return nil, false
	}
	r.pos += uint64(n)
	return data, true
}

func (r *lsassReader) peek(n int) ([]byte, bool) {
	if r.buf != nil {
		if r.pos+uint64(n) > uint64(len(r.buf)) {
			return nil, false
		}
		return r.buf[r.pos : r.pos+uint64(n)], true
	}
	return r.md.ReadAt(r.pos, n)
}

func (r *lsassReader) readUint() (uint64, bool) {
	n := 8
	if !r.x64 {
		n = 4
	}
	data, ok := r.read(n)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(data), true
}

func (r *lsassReader) readInt() (int64, bool) {
	n := 8
	if !r.x64 {
		n = 4
	}
	data, ok := r.read(n)
	if !ok {
		return 0, false
	}
	return int64(binary.LittleEndian.Uint64(data)), true
}

// getPtr 读取地址 pos 处的指针值。
func (r *lsassReader) getPtr(pos uint64) (uint64, bool) {
	r.move(pos)
	return r.readUint()
}

// getPtrWithOffset 读取相对 pos 偏移处的内容。
//
// x64：读 4 字节有符号偏移，返回 pos+4+offset（对应 GenericReader 的 rip-relative）。
// x86：直接读指针。
func (r *lsassReader) getPtrWithOffset(pos int64) (uint64, bool) {
	if r.x64 {
		r.move(uint64(pos))
		data, ok := r.read(4)
		if !ok {
			return 0, false
		}
		off := int64(int32(binary.LittleEndian.Uint32(data)))
		return uint64(pos + 4 + off), true
	}
	r.move(uint64(pos))
	return r.readUint()
}

// unicodeString 是 LSA_UNICODE_STRING。
type unicodeString struct {
	length    uint16
	maxLength uint16
	buffer    uint64
}

func (r *lsassReader) readUnicodeString() (*unicodeString, bool) {
	data, ok := r.read(4)
	if !ok {
		return nil, false
	}
	us := &unicodeString{
		length:    binary.LittleEndian.Uint16(data[:2]),
		maxLength: binary.LittleEndian.Uint16(data[2:4]),
	}
	r.align(0)
	us.buffer, ok = r.readUint()
	if !ok {
		return nil, false
	}
	return us, true
}

// readString 读取 unicode 字符串的实际内容（buf 模式读内存缓冲，否则读 VA）。
func (r *lsassReader) readString(us *unicodeString) (string, bool) {
	if us.buffer == 0 || us.length == 0 {
		return "", true
	}
	var data []byte
	if r.buf != nil {
		if us.buffer+uint64(us.length) > uint64(len(r.buf)) {
			return "", false
		}
		data = r.buf[us.buffer : us.buffer+uint64(us.length)]
	} else {
		var ok bool
		data, ok = r.md.ReadAt(us.buffer, int(us.length))
		if !ok {
			return "", false
		}
	}
	s := decodeUTF16LEString(data)
	s = strings.TrimRight(s, "\x00")
	if !isReadableText(s) {
		// 损坏数据按 UTF-16 硬解码出的乱码（如孤立代理、罕见区块字符
		// 拼凑的垃圾）不能当真实用户名/域名显示，返回失败由调用方忽略。
		return "", false
	}
	return s, true
}

// isReadableText 判断解码后的字符串是否像真实可读文本。
//
// 参考实现（pypykatz）用 Python 的 decode('utf-16-le')，遇到无效
// UTF-16（奇数长度、孤立代理）会抛 UnicodeDecodeError，从而回退 hex。
// Go 的 decodeUTF16LEString 对任意字节几乎总返回非空字符串，损坏数据
// 会被硬解码成由孤立代理/罕见区块字符拼凑的乱码。这里用「常见文本字符
// 占比」近似判断：真实用户名/域名/密码几乎只由常见文本字符组成，垃圾
// 数据则混入大量罕见字符。不可读时由调用方过滤（用户名显示为空、
// 密码回退 hex）。
func isReadableText(s string) bool {
	if s == "" {
		return false
	}
	total, common := 0, 0
	for _, r := range s {
		if isJunkRune(r) {
			// 出现明确垃圾区块字符（数学符号、印度系文字、CJK 部首补充等）
			// 的字符串几乎不可能是真实文本，直接判不可读。
			return false
		}
		total++
		if isCommonTextRune(r) {
			common++
		}
	}
	// 常见文本字符占比 ≥ 60% 视为可读。
	return common*10 >= total*6
}

// isJunkRune 判断字符是否属于「垃圾区块」。
//
// 真实用户名/域名/密码几乎不会使用这些区块：数学字母数字符号、
// Letterlike Symbols、各类印度系文字（天城文/古木基文/泰文等）、
// CJK 部首补充、带圈/括号数字、制表符等。垃圾数据硬解码后常混入。
func isJunkRune(r rune) bool {
	switch {
	case r >= 0x0900 && r <= 0x0DFF: // 天城文/孟加拉文/古木基文/泰文等印度系
		return true
	case r >= 0x1200 && r <= 0x137F: // 埃塞俄比亚文
		return true
	case r >= 0x2000 && r <= 0x206F: // 通用标点（排除部分）
		return r != ' ' && r != '\t'
	case r >= 0x2100 && r <= 0x214F: // Letterlike Symbols（含 ⅄）
		return true
	case r >= 0x2150 && r <= 0x218F: // 数字形式
		return true
	case r >= 0x2300 && r <= 0x23FF: // 杂项技术符号
		return true
	case r >= 0x2460 && r <= 0x24FF: // 带圈数字/字母
		return true
	case r >= 0x25A0 && r <= 0x25FF: // 几何图形
		return true
	case r >= 0x2E80 && r <= 0x2EFF: // CJK 部首补充
		return true
	case r >= 0x1D400 && r <= 0x1D7FF: // 数学字母数字符号
		return true
	case r >= 0x1F000 && r <= 0x1FAFF: // 麻将/扑克/杂项符号与表情（密码罕见）
		return true
	}
	return false
}

// isCommonTextRune 判断字符是否属于常见文本字符集。
//
// 覆盖：ASCII 可打印、Latin-1 补充、CJK 统一表意、假名、韩文音节、
// 全角标点、常见空白。垃圾数据解码出的罕见区块（数学符号、天城文、
// 各类扩展区、代理区）都不在列。
func isCommonTextRune(r rune) bool {
	switch {
	case r >= 0x20 && r <= 0x7E: // ASCII 可打印
		return true
	case r >= 0xA0 && r <= 0x17F: // Latin-1 补充 + Latin 扩展-A
		return true
	case r == '　': // 全角空格
		return true
	case r >= 0x3000 && r <= 0x303F: // CJK 标点
		return true
	case r >= 0x3040 && r <= 0x30FF: // 平假名/片假名
		return true
	case r >= 0x3400 && r <= 0x4DBF: // CJK 扩展-A
		return true
	case r >= 0x4E00 && r <= 0x9FFF: // CJK 统一表意
		return true
	case r >= 0xF900 && r <= 0xFAFF: // CJK 兼容表意
		return true
	case r >= 0xAC00 && r <= 0xD7AF: // 韩文音节
		return true
	case r >= 0xFF00 && r <= 0xFFEF: // 全角/半角形式
		return true
	}
	return false
}

// ---- LSA 密钥 ----

// lsaKeys 是恢复出的 LSA 加密密钥。
type lsaKeys struct {
	iv     []byte
	desKey []byte
	aesKey []byte
}

// acquireLSAKeys 定位并读取 LSA 加密密钥。
//
// 参考 LsaDecryptor_NT6：先在 lsasrv.dll 找签名，再按模板偏移
// 依次读取 IV 与 DES/AES 密钥（BCRYPT key 结构，tag 校验）。
func acquireLSAKeys(r *lsassReader, tpl *lsaX64Template) (*lsaKeys, error) {
	sigPos, err := r.md.SearchInModule("lsasrv.dll", tpl.signature)
	if err != nil || sigPos < 0 {
		return nil, errors.New(i18n.T("winhash.err.lsa_sig"))
	}

	keys := &lsaKeys{}

	// IV
	ptrIV, ok := r.getPtrWithOffset(sigPos + int64(tpl.offsetToIVPtr))
	if !ok {
		return nil, errors.New(i18n.T("winhash.err.lsa_iv"))
	}
	r.move(ptrIV)
	iv, ok := r.read(tpl.ivLen)
	if !ok {
		return nil, errors.New(i18n.T("winhash.err.lsa_iv"))
	}
	keys.iv = iv

	// DES/AES key
	if keys.desKey, err = readBCRYPTKey(r, sigPos, tpl.offsetToDESKeyPtr); err != nil {
		return nil, err
	}
	if keys.aesKey, err = readBCRYPTKey(r, sigPos, tpl.offsetToAESKeyPtr); err != nil {
		return nil, err
	}
	return keys, nil
}

// readBCRYPTKey 读取 BCRYPT 密钥（句柄结构 + key 结构，校验 tag）。
func readBCRYPTKey(r *lsassReader, sigPos int64, offset int) ([]byte, error) {
	ptrHandle, ok := r.getPtrWithOffset(sigPos + int64(offset))
	if !ok {
		return nil, errors.New(i18n.T("winhash.err.lsa_key"))
	}
	ptrKey, ok := r.getPtr(ptrHandle)
	if !ok {
		return nil, errors.New(i18n.T("winhash.err.lsa_key"))
	}
	// KIWI_BCRYPT_HANDLE_KEY: size(4) + tag(4) + hAlgorithm(ptr) + ptr_key(ptr) + unk0(ptr)
	r.move(ptrKey)
	r.read(8)    // size + tag
	r.readUint() // hAlgorithm
	ptrHardKey, ok := r.readUint()
	if !ok {
		return nil, errors.New(i18n.T("winhash.err.lsa_key"))
	}
	// KIWI_BCRYPT_KEY81: size(4)+tag(4)+type(4)+unk0..4(20)+align+unk5(ptr)+unk6..9(16)+hardkey
	r.move(ptrHardKey)
	r.read(32) // size+tag+type+unk0..4
	r.align(0)
	r.readUint()          // unk5
	r.read(16)            // unk6..9
	data, ok := r.read(4) // cbSecret
	if !ok {
		return nil, errors.New(i18n.T("winhash.err.lsa_key"))
	}
	cb := int(binary.LittleEndian.Uint32(data))
	hardkey, ok := r.read(cb)
	if !ok {
		return nil, errors.New(i18n.T("winhash.err.lsa_key"))
	}
	return hardkey, nil
}

// decrypt 用 LSA 密钥解密数据（对齐 LsaDecryptor_NT6.decrypt）。
//
// 数据长度能被 8 整除时用 TDES-CBC（密钥为 DES key），否则用 AES-CFB(128)。
func (k *lsaKeys) decrypt(r *lsassReader, encrypted []byte) []byte {
	size := len(encrypted)
	if size == 0 {
		return nil
	}
	if size%8 != 0 {
		if k.aesKey == nil || k.iv == nil {
			return nil
		}
		block, err := aes.NewCipher(k.aesKey)
		if err != nil {
			return nil
		}
		out := make([]byte, size)
		cipher.NewCFBDecrypter(block, k.iv).XORKeyStream(out, encrypted)
		return out
	}
	if k.desKey == nil || k.iv == nil {
		return nil
	}
	block, err := des.NewTripleDESCipher(k.desKey)
	if err != nil {
		return nil
	}
	if len(k.iv) < 8 {
		return nil
	}
	out := make([]byte, size)
	cipher.NewCBCDecrypter(block, k.iv[:8]).CryptBlocks(out, encrypted)
	return out
}

// ---- MSV 包 ----

// MSVCred 是一条 MSV 凭证。
type MSVCred struct {
	Username string
	Domain   string
	NThash   string
	LMHash   string
	SHAHash  string
	DPAPI    string
	IsIso    bool
	EncBlob  []byte
}

// LogonSession 是一次登录会话。
type LogonSession struct {
	AuthID        uint64
	SessionID     uint32
	Username      string
	DomainName    string
	LogonServer   string
	LogonTime     uint64
	SID           string
	MSVCreds      []MSVCred
	WDIGESTCreds  []WDigestCred
	SSPCreds      []SSPCred
	LiveSSPCreds  []LiveSSPCred
	KerberosCreds []KerberosCred
	TSPkgCreds    []TSPkgCred
	DPAPICreds    []DPAPICred
	CloudapCreds  []CloudapCred
	CredmanCreds  []CredmanCred
}

// LSASSResult 是 LSASS 解析结果。
type LSASSResult struct {
	BuildNumber uint32
	Arch        string
	Sessions    []LogonSession
	Orphaned    []MSVCred
	// 各包的孤立凭证（luid 未关联到任何会话）。
	OrphanedWDIGEST  []WDigestCred
	OrphanedSSP      []SSPCred
	OrphanedLiveSSP  []LiveSSPCred
	OrphanedTSPkg    []TSPkgCred
	OrphanedKerberos []KerberosCred
	OrphanedDPAPI    []DPAPICred
	OrphanedCloudap  []CloudapCred
	Errors           []string
}

// ParseLSASS 解析 lsass minidump，提取 MSV 凭证。
func ParseLSASS(data []byte) (*LSASSResult, error) {
	md, err := mdmp.Open(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.mdmp"), err)
	}
	return parseLSASSFrom(md)
}

// parseLSASSFrom 从任意 procMem 来源解析 LSASS 凭证。
func parseLSASSFrom(m procMem) (*LSASSResult, error) {
	r := newLsassReader(m)
	res := &LSASSResult{
		BuildNumber: m.BuildNumber(),
		Arch:        "x86",
	}
	if m.ArchAMD64() {
		res.Arch = "x64"
	}

	// LSA 密钥
	lsaTpl := &lsaX64Templates[5] // x64-6（Win10 1809 ~ Win11 前）
	keys, err := acquireLSAKeys(r, lsaTpl)
	if err != nil {
		// 尝试其它模板（暴力法）
		for i := range lsaX64Templates {
			if i == 5 {
				continue
			}
			if k, err2 := acquireLSAKeys(r, &lsaX64Templates[i]); err2 == nil {
				keys = k
				err = nil
				break
			}
		}
		if err != nil {
			return nil, err
		}
	}

	// MSV 凭证（build 未知时依次尝试全部模板）
	tpl := msvX64Template(m.BuildNumber())
	sessions, orphaned, err := parseMSV(r, keys, m, tpl)
	if err != nil || (len(sessions) == 0 && m.BuildNumber() == 0) {
		for i := range msvX64TemplatesAll {
			if bytes.Equal(msvX64TemplatesAll[i].signature, tpl.signature) {
				continue
			}
			s, o, err2 := parseMSV(r, keys, m, msvX64TemplatesAll[i])
			if err2 == nil && len(s) > 0 {
				sessions, orphaned, err = s, o, nil
				break
			}
		}
	}
	if err != nil {
		return nil, err
	}
	res.Sessions = sessions
	res.Orphaned = orphaned

	// 各包凭证（对齐 pypykatz.start 顺序：wdigest/kerberos/tspkg/ssp/dpapi/cloudap/livessp）
	runPackage := func(name string, fn func() ([]WDigestCred, error), orphan *[]WDigestCred) {
		creds, err := fn()
		if err != nil {
			res.Errors = append(res.Errors, name+": "+err.Error())
			return
		}
		for _, c := range creds {
			if i := findSession(res.Sessions, c.LUID); i >= 0 {
				switch name {
				case "wdigest":
					res.Sessions[i].WDIGESTCreds = append(res.Sessions[i].WDIGESTCreds, c)
				case "ssp":
					res.Sessions[i].SSPCreds = append(res.Sessions[i].SSPCreds, c)
				case "livessp":
					res.Sessions[i].LiveSSPCreds = append(res.Sessions[i].LiveSSPCreds, c)
				}
			} else {
				*orphan = append(*orphan, c)
			}
		}
	}

	build := m.BuildNumber()
	runPackage("wdigest", func() ([]WDigestCred, error) { return parseWDIGEST(r, keys, build) }, &res.OrphanedWDIGEST)
	runPackage("ssp", func() ([]WDigestCred, error) { return parseSSP(r, keys, build) }, &res.OrphanedSSP)
	runPackage("livessp", func() ([]WDigestCred, error) { return parseLiveSSP(r, keys) }, &res.OrphanedLiveSSP)

	// tspkg（独立类型）
	if tspkgCreds, err := parseTSPkg(r, keys, build); err != nil {
		res.Errors = append(res.Errors, "tspkg: "+err.Error())
	} else {
		for _, c := range tspkgCreds {
			if i := findSession(res.Sessions, c.LUID); i >= 0 {
				res.Sessions[i].TSPkgCreds = append(res.Sessions[i].TSPkgCreds, c)
			} else {
				res.OrphanedTSPkg = append(res.OrphanedTSPkg, c)
			}
		}
	}

	// dpapi（独立类型）
	if dpapiCreds, err := parseDPAPI(r, keys, build); err != nil {
		res.Errors = append(res.Errors, "dpapi: "+err.Error())
	} else {
		for _, c := range dpapiCreds {
			if i := findSession(res.Sessions, c.LUID); i >= 0 {
				res.Sessions[i].DPAPICreds = append(res.Sessions[i].DPAPICreds, c)
			} else {
				res.OrphanedDPAPI = append(res.OrphanedDPAPI, c)
			}
		}
	}

	// cloudap（独立类型）
	if cloudCreds, err := parseCloudAP(r, keys, build); err != nil {
		res.Errors = append(res.Errors, "cloudap: "+err.Error())
	} else {
		for _, c := range cloudCreds {
			if i := findSession(res.Sessions, c.LUID); i >= 0 {
				res.Sessions[i].CloudapCreds = append(res.Sessions[i].CloudapCreds, c)
			} else {
				res.OrphanedCloudap = append(res.OrphanedCloudap, c)
			}
		}
	}

	// kerberos（独立类型）
	if kerbCreds, err := parseKerberos(r, keys, build); err != nil {
		res.Errors = append(res.Errors, "kerberos: "+err.Error())
	} else {
		for _, c := range kerbCreds {
			if i := findSession(res.Sessions, c.LUID); i >= 0 {
				res.Sessions[i].KerberosCreds = append(res.Sessions[i].KerberosCreds, c)
			} else {
				res.OrphanedKerberos = append(res.OrphanedKerberos, c)
			}
		}
	}
	return res, nil
}

// findSession 按 luid 查找会话索引，未找到返回 -1。
func findSession(sessions []LogonSession, luid uint64) int {
	for i := range sessions {
		if sessions[i].AuthID == luid {
			return i
		}
	}
	return -1
}

// parseMSV 定位并遍历 MSV logon session 链表。
func parseMSV(r *lsassReader, keys *lsaKeys, m procMem, tpl msvTemplate) ([]LogonSession, []MSVCred, error) {
	sigPos, err := m.SearchInModule("lsasrv.dll", tpl.signature)
	if err != nil || sigPos < 0 {
		return nil, nil, errors.New(i18n.T("winhash.err.msv_sig"))
	}

	// 第一个 session 指针
	ptrEntryLoc, ok := r.getPtrWithOffset(sigPos + int64(tpl.firstEntryOffset))
	if !ok {
		return nil, nil, errors.New(i18n.T("winhash.err.msv_list"))
	}
	ptrEntry, ok := r.getPtr(ptrEntryLoc)
	if !ok || ptrEntry == 0 {
		return nil, nil, errors.New(i18n.T("winhash.err.msv_list"))
	}

	// 遍历链表（对齐 walk_list：head 指针位置视为已见、max 255、已见去重）
	var sessions []LogonSession
	var orphaned []MSVCred
	seen := map[uint64]bool{ptrEntryLoc: true}
	ptr := ptrEntry
	entryLoc := uint64(0)
	for i := 0; i < 255; i++ {
		if ptr == 0 || seen[ptr] {
			break
		}
		seen[ptr] = true
		entryLoc = ptr

		entry, flink, err := readList63(r, ptr)
		if err != nil {
			break
		}
		session := parseLogonSession(r, entry)
		// 凭证
		creds := parseCredentials(r, keys, entry.credentialsListPtr)
		for _, c := range creds {
			msvCred := decryptMSVCred(r, keys, c)
			if msvCred != nil {
				if msvCred.isOrph {
					orphaned = append(orphaned, msvCred.cred)
				} else {
					session.MSVCreds = append(session.MSVCreds, msvCred.cred)
				}
			}
		}
		// 会话内的 CredentialManager（credman 包）
		session.CredmanCreds = parseCredman(r, keys, entry.credentialManager, entry.luid)
		sessions = append(sessions, session)

		ptr = flink
		_ = entryLoc
	}
	return sessions, orphaned, nil
}

// listEntry63 是 KIWI_MSV1_0_LIST_63 的关键字段。
type listEntry63 struct {
	luid               uint64
	sessionID          uint32
	username           *unicodeString
	domain             *unicodeString
	sidPtr             uint64
	logonTime          uint64
	logonServer        *unicodeString
	credentialsListPtr uint64
	credentialManager  uint64
}

// readUint32 读取 4 字节无符号小端（ULONG/DWORD）。
func (r *lsassReader) readUint32() (uint32, bool) {
	data, ok := r.read(4)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint32(data), true
}

// readLUID 读取 LUID（始终 8 字节：LowPart DWORD + HighPart LONG）。
func (r *lsassReader) readLUID() (uint64, bool) {
	return r.readUint()
}

// readFiletime 读取 FILETIME（8 字节）。
func (r *lsassReader) readFiletime() (uint64, bool) {
	return r.readUint()
}

// readBytes 读取 n 字节原始数据。
func (r *lsassReader) readBytes(n int) ([]byte, bool) {
	return r.read(n)
}

// readMaxData 读取 LSA_UNICODE_STRING 的 MaximumLength 字节（对齐 read_maxdata）。
func (r *lsassReader) readMaxData(us *unicodeString) ([]byte, bool) {
	if us.buffer == 0 || us.maxLength == 0 {
		return nil, false
	}
	return r.readAt(us.buffer, int(us.maxLength))
}

// readRaw 读取 LSA_UNICODE_STRING buffer 处 size 字节（对齐 read_raw）。
func (r *lsassReader) readRaw(us *unicodeString, size int) ([]byte, bool) {
	if us.buffer == 0 {
		return nil, false
	}
	return r.readAt(us.buffer, size)
}

// readPtr 读取地址 addr 处的指针值。
func (r *lsassReader) readPtr(addr uint64) (uint64, bool) {
	if r.buf != nil {
		if addr+8 > uint64(len(r.buf)) {
			return 0, false
		}
		return binary.LittleEndian.Uint64(r.buf[addr : addr+8]), true
	}
	return r.md.ReadUintAt(addr)
}

// readAt 读取地址 addr 处 n 字节（buf 模式与 VA 模式通用）。
func (r *lsassReader) readAt(addr uint64, n int) ([]byte, bool) {
	if r.buf != nil {
		if addr+uint64(n) > uint64(len(r.buf)) {
			return nil, false
		}
		return r.buf[addr : addr+uint64(n)], true
	}
	return r.md.ReadAt(addr, n)
}

// readSIDAt 读取地址 ptr 处的 SID 并格式化。
func (r *lsassReader) readSIDAt(ptr uint64) (string, bool) {
	if ptr == 0 {
		return "", false
	}
	head, ok := r.readAt(ptr, 8)
	if !ok || len(head) < 2 {
		return "", false
	}
	cnt := int(head[1])
	data, ok := r.readAt(ptr, 8+cnt*4)
	if !ok {
		return "", false
	}
	return formatSID(data), true
}

// decryptPassword 用 LSA 密钥解密并解码（对齐 PackageDecryptor.decrypt_password）。
//
// bytesExpected=true 时返回原始字节；否则尝试 UTF-16LE（去尾 \x00），
// 失败则依次尝试 UTF-8 / ASCII / hex。segmentSize 控制 CFB 分段大小。
func (k *lsaKeys) decryptPassword(r *lsassReader, encrypted []byte, bytesExpected bool, segmentSize int) (string, []byte) {
	raw := k.decryptWithSegment(r, encrypted, segmentSize)
	if raw == nil || len(raw) == 0 {
		return "", nil
	}
	if bytesExpected {
		return hex.EncodeToString(raw), raw
	}
	// 尝试 UTF-16LE 解码；若结果不像可读文本（损坏数据/解密失败的垃圾），
	// 回退 hex 显示，避免把乱码当密码输出（对齐参考实现 UnicodeDecodeError
	// 回退 hex 的行为）。
	if s := decodeUTF16LEString(raw); isReadableText(strings.TrimRight(s, "\x00")) {
		return strings.TrimRight(s, "\x00"), raw
	}
	if isPrintableASCII(raw) {
		return strings.TrimRight(string(raw), "\x00"), raw
	}
	return hex.EncodeToString(raw), raw
}

// decryptWithSegment 同 decrypt，但允许指定 CFB segment_size（默认 128）。
func (k *lsaKeys) decryptWithSegment(r *lsassReader, encrypted []byte, segmentSize int) []byte {
	if segmentSize == 0 {
		segmentSize = 128
	}
	size := len(encrypted)
	if size == 0 {
		return nil
	}
	if size%8 != 0 {
		if k.aesKey == nil || k.iv == nil {
			return nil
		}
		block, err := aes.NewCipher(k.aesKey)
		if err != nil {
			return nil
		}
		if segmentSize == 8 {
			return aesCFB8(block, k.iv, encrypted)
		}
		if segmentSize != 128 {
			return nil
		}
		out := make([]byte, size)
		cipher.NewCFBDecrypter(block, k.iv).XORKeyStream(out, encrypted)
		return out
	}
	if k.desKey == nil || k.iv == nil {
		return nil
	}
	block, err := des.NewTripleDESCipher(k.desKey)
	if err != nil {
		return nil
	}
	if len(k.iv) < 8 {
		return nil
	}
	out := make([]byte, size)
	cipher.NewCBCDecrypter(block, k.iv[:8]).CryptBlocks(out, encrypted)
	return out
}

// aesCFB8 实现 CFB-8（segment_size=8）解密（对齐 unicrypto MODE_CFB segment_size=8）。
func aesCFB8(block cipher.Block, iv, data []byte) []byte {
	out := make([]byte, len(data))
	reg := make([]byte, block.BlockSize())
	copy(reg, iv)
	enc := make([]byte, block.BlockSize())
	for i := range data {
		block.Encrypt(enc, reg)
		b := data[i] ^ enc[0]
		out[i] = b
		copy(reg, reg[1:])
		reg[len(reg)-1] = b
	}
	return out
}

// isPrintableASCII 判断是否为可打印 ASCII（UTF-16 解码失败时的回退）。
func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// formatGUID 格式化 16 字节 GUID 为字符串（对齐 win_datatypes.GUID.value）。
func formatGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	d4a := uint16(b[8])<<8 | uint16(b[9])
	d4b := uint64(b[10])<<40 | uint64(b[11])<<32 | uint64(b[12])<<24 | uint64(b[13])<<16 | uint64(b[14])<<8 | uint64(b[15])
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", d1, d2, d3, d4a, d4b)
}

// walkList 遍历双向链表直到回到起点（对齐 walk_list：max_walk、已见去重）。
// head 是链表头指针的存储位置（先视为已见）；start 是首个实体地址。
// next 返回给定地址处链表项的 Flink；fn 处理该项。
func walkList(r *lsassReader, head, start uint64, maxWalk int, next func(addr uint64) (uint64, bool), fn func(addr uint64) error) {
	if maxWalk <= 0 {
		maxWalk = 255
	}
	seen := map[uint64]bool{head: true}
	addr := start
	for i := 0; i < maxWalk; i++ {
		if addr == 0 || seen[addr] {
			break
		}
		seen[addr] = true
		if err := fn(addr); err != nil {
			break
		}
		flink, ok := next(addr)
		if !ok || flink == 0 || seen[flink] {
			break
		}
		addr = flink
	}
}

// maxAVLDepth 限制 AVL 树递归深度。AVL 树高度 O(log n)，正常内存里
// 即使上千万节点深度也不超过 ~50；镜像损坏时左/右指针可能成环，
// 若不限制会无限递归导致栈溢出（fatal error: stack overflow）。
const maxAVLDepth = 256

// walkAVL 遍历 AVL 树，收集 OrderedPointer 值（对齐 walk_avl）。
//
// nodePtr 指向 RTL_AVL_TABLE（或其中的 RTL_BALANCED_LINKS，布局相同起始）。
// depth 为剩余递归深度上限，防止损坏指针成环时栈溢出。
func walkAVL(r *lsassReader, nodePtr uint64, out *[]uint64, depth int) {
	if nodePtr == 0 || depth <= 0 {
		return
	}
	r.move(nodePtr)
	r.readUint() // BalancedRoot.Parent
	left, _ := r.readUint()
	right, _ := r.readUint()
	r.read(1) // Balance
	r.read(3) // Reserved
	r.align(0)
	ordered, _ := r.readUint()
	if ordered != 0 {
		*out = append(*out, ordered)
	}
	if left != 0 {
		walkAVL(r, left, out, depth-1)
	}
	if right != 0 {
		walkAVL(r, right, out, depth-1)
	}
}

// readLSAUNICODEStringBytes 读取 unicode 字符串的原始字节（对齐 read_data：Length 字节）。
func (r *lsassReader) readLSAUNICODEStringBytes(us *unicodeString) ([]byte, bool) {
	if us.buffer == 0 || us.length == 0 {
		return nil, false
	}
	return r.readAt(us.buffer, int(us.length))
}

// readList63 读取 KIWI_MSV1_0_LIST_63（X64），返回结构体与 Flink。
//
// 字段布局按参考实现逐字段对齐（X64：指针/HANDLE 8 字节、ULONG/DWORD 4 字节、
// 每个 ULONG 后按 8 字节对齐）：
// Flink(8) Blink(8) unk0(8) unk1(4) +al(4) unk2(8) unk3(4) unk4(4) unk5(4)
// +al(4) hSem6(8) unk7(8) hSem8(8) unk9(8) unk10(8) unk11(4) unk12(4) unk13(8)
// LUID(8) LUID2(8) waza(12) +al(4) UserName(16) Domaine(16) unk14(8) unk15(8)
// Type(16) pSid(8) LogonType(4) +al(4) unk18(8) Session(4) +al(4) LogonTime(8)
// LogonServer(16) Credentials_list_ptr(8)
func readList63(r *lsassReader, addr uint64) (*listEntry63, uint64, error) {
	r.move(addr)
	entry := &listEntry63{}

	flink, ok := r.readUint()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	r.readUint()   // Blink
	r.readUint()   // unk0
	r.readUint32() // unk1 (ULONG)
	r.align(0)
	r.readUint()   // unk2
	r.readUint32() // unk3
	r.readUint32() // unk4
	r.readUint32() // unk5
	r.align(0)
	r.readUint()   // hSemaphore6 (HANDLE)
	r.readUint()   // unk7
	r.readUint()   // hSemaphore8
	r.readUint()   // unk9
	r.readUint()   // unk10
	r.readUint32() // unk11
	r.readUint32() // unk12
	r.readUint()   // unk13
	r.align(0)
	entry.luid, ok = r.readUint()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	r.readUint() // Secondary LUID
	r.read(12)   // waza
	r.align(0)
	entry.username, ok = r.readUnicodeString()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	entry.domain, ok = r.readUnicodeString()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	r.readUint()          // unk14
	r.readUint()          // unk15
	r.readUnicodeString() // Type
	entry.sidPtr, ok = r.readUint()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	r.readUint32() // LogonType (ULONG)
	r.align(0)
	r.readUint() // unk18
	sessionID, ok := r.readUint32()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	entry.sessionID = sessionID
	r.align(0)
	entry.logonTime, ok = r.readUint()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	entry.logonServer, ok = r.readUnicodeString()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	entry.credentialsListPtr, ok = r.readUint()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	// KIWI_MSV1_0_LIST_63 剩余字段（对齐参考实现）。
	r.readUint() // unk19
	r.readUint() // unk20
	r.readUint() // unk21
	r.readUint32()
	r.readUint32()
	r.readUint32()
	r.readUint32()
	r.readUint32()
	r.align(0)
	r.readUint() // unk27
	r.readUint() // unk28
	r.readUint() // unk29
	entry.credentialManager, ok = r.readUint()
	if !ok {
		return nil, 0, errors.New(i18n.T("winhash.err.msv_list"))
	}
	return entry, flink, nil
}

// parseLogonSession 从链表项提取会话信息。
func parseLogonSession(r *lsassReader, entry *listEntry63) LogonSession {
	ls := LogonSession{
		AuthID:    entry.luid,
		SessionID: entry.sessionID,
		LogonTime: entry.logonTime,
	}
	if s, ok := r.readString(entry.username); ok {
		ls.Username = s
	}
	if s, ok := r.readString(entry.domain); ok {
		ls.DomainName = s
	}
	if s, ok := r.readString(entry.logonServer); ok {
		ls.LogonServer = s
	}
	// SID
	if s, ok := r.readSIDAt(entry.sidPtr); ok {
		ls.SID = s
	} else {
		// 对齐参考实现：pSid 无法读取时显示 None。
		ls.SID = "None"
	}
	return ls
}

// formatSID 格式化 SID 二进制为字符串。
func formatSID(data []byte) string {
	if len(data) < 8 {
		return ""
	}
	rev := data[0]
	cnt := int(data[1])
	auth := uint64(0)
	for i := 2; i < 8; i++ {
		auth = auth<<8 + uint64(data[i])
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", rev, auth)
	for i := 0; i < cnt && 8+i*4+4 <= len(data); i++ {
		sb.WriteString(fmt.Sprintf("-%d", binary.LittleEndian.Uint32(data[8+i*4:8+i*4+4])))
	}
	return sb.String()
}

// credentialEnc 是 KIWI_MSV1_0_PRIMARY_CREDENTIAL_ENC。
type credentialEnc struct {
	encryptedCredentials *unicodeString
}

// parseCredentials 遍历 session 的凭证列表，返回加密凭证数据。
//
// 对齐 add_credentials/add_primary_credentials：CREDENTIAL_LIST →
// PRIMARY_CREDENTIAL_ENC → encrypted_credentials（LSA_UNICODE_STRING 的字节）。
func parseCredentials(r *lsassReader, keys *lsaKeys, listPtr uint64) [][]byte {
	if listPtr == 0 {
		return nil
	}
	var out [][]byte
	seen := map[uint64]bool{}
	ptr := listPtr
	for i := 0; i < 255; i++ {
		if ptr == 0 || seen[ptr] {
			break
		}
		seen[ptr] = true
		r.move(ptr)
		flink, ok := r.readUint()
		if !ok {
			break
		}
		// KIWI_MSV1_0_CREDENTIAL_LIST: AuthenticationPackageId = DWORD(4) + align
		r.readUint32() // AuthenticationPackageId
		r.align(0)
		primaryPtr, ok := r.readUint()
		if !ok {
			break
		}
		if primaryPtr != 0 {
			out = append(out, parsePrimaryCredentials(r, primaryPtr)...)
		}
		ptr = flink
	}
	return out
}

// parsePrimaryCredentials 遍历 PRIMARY_CREDENTIAL 链表，返回加密的凭证数据。
func parsePrimaryCredentials(r *lsassReader, primaryPtr uint64) [][]byte {
	var out [][]byte
	seen := map[uint64]bool{}
	ptr := primaryPtr
	for i := 0; i < 255; i++ {
		if ptr == 0 || seen[ptr] {
			break
		}
		seen[ptr] = true
		r.move(ptr)
		flink, ok := r.readUint()
		if !ok {
			break
		}
		// KIWI_MSV1_0_PRIMARY_CREDENTIAL_ENC:
		// Flink(8) + Primary(ANSI_STRING: Length 2 + Max 2 + Buffer 8 = 12) + align
		r.read(12) // Primary（ANSI_STRING）
		r.align(0)
		enc, ok := r.readUnicodeString()
		if !ok {
			break
		}
		if enc.buffer != 0 && enc.length != 0 {
			if data, ok := r.md.ReadAt(enc.buffer, int(enc.length)); ok {
				out = append(out, data)
			}
		}
		ptr = flink
	}
	return out
}

// decryptMSVCred 解密一条加密凭证。
type decryptedCred struct {
	cred   MSVCred
	isOrph bool
}

func decryptMSVCred(r *lsassReader, keys *lsaKeys, encrypted []byte) *decryptedCred {
	dec := keys.decrypt(r, encrypted)
	if dec == nil || len(dec) == 0 {
		return nil
	}

	// 对齐 MSV1_0_PRIMARY_CREDENTIAL_STRANGE_DEC（0xcc tag 的特殊结构，
	// 无用户名/域名，仅有 NT/SHA 哈希）。
	if len(dec) == 0x60 && len(dec) >= 8 && bytes.Equal(dec[4:8], []byte{0xcc, 0xcc, 0xcc, 0xcc}) {
		dr := &lsassReader{x64: true, buf: dec}
		dr.pos = 0
		dr.read(2) // unk1
		dr.read(2) // unk2
		dr.read(4) // tag
		dr.read(4) // unk_remaining_size
		dr.read(40)
		dr.read(4) // LengthOfNtOwfPassword
		nt, ok := dr.read(16)
		if !ok {
			return nil
		}
		dr.read(4) // LengthOfShaOwfPassword
		sha, ok := dr.read(20)
		if !ok {
			return nil
		}
		cred := MSVCred{}
		cred.NThash = hex.EncodeToString(nt)
		cred.SHAHash = hex.EncodeToString(sha)
		return &decryptedCred{cred: cred}
	}

	// 对齐 MSV1_0_PRIMARY_CREDENTIAL_10_1607_DEC（X64）
	dr := &lsassReader{x64: true, buf: dec}
	dr.pos = 0

	domainStr, _ := dr.readUnicodeString()
	userStr, _ := dr.readUnicodeString()
	dr.readUint() // pNtlmCredIsoInProc
	iso := readByte(dr)
	readByte(dr) // isNtOwfPassword
	readByte(dr) // isLmOwfPassword
	readByte(dr) // isShaOwPassword
	readByte(dr) // isDPAPIProtected
	readByte(dr) // align0
	readByte(dr) // align1
	readByte(dr) // align2
	dr.read(4)   // credKeyType
	dr.read(2)   // isoSize
	dpapi, _ := dr.read(20)

	cred := MSVCred{IsIso: iso[0] != 0}
	if !cred.IsIso {
		nt, ok := dr.read(16)
		lm, ok2 := dr.read(16)
		sha, ok3 := dr.read(20)
		if ok && ok2 && ok3 {
			// 对齐 pypykatz：LM 为全零时显示 NA（参考实现的 NA 即 0x00... 空）
			cred.NThash = hex.EncodeToString(nt)
			cred.LMHash = hex.EncodeToString(lm)
			cred.SHAHash = hex.EncodeToString(sha)
		}
	} else {
		if data, ok := dr.read(0); ok {
			cred.EncBlob = data
		}
	}
	if !bytes.Equal(dpapi, make([]byte, 16)) {
		cred.DPAPI = hex.EncodeToString(dpapi)
	}

	if s, ok := dr.readString(userStr); ok {
		cred.Username = s
	}
	if s, ok := dr.readString(domainStr); ok {
		cred.Domain = s
	}
	return &decryptedCred{cred: cred}
}

// readByte 读取 1 字节（对齐 reader.read(1)）。
func readByte(r *lsassReader) []byte {
	b, _ := r.read(1)
	return b
}
