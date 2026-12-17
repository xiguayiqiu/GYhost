// Package winhash 的解密功能（对齐 pypykatz 的 utils/crypto 其余模块）。
//
// 参考实现：
//   - gppassword.py  -> GPPassword（Group Policy 密码，AES-256-CBC 固定密钥）
//   - others.py      -> VNCDecrypt（VNC 密码，DES-CBC 固定密钥）
//   - ofcdecrypt.py  -> TrendmicroDecrypt（TrendMicro OfficeScan 配置密码，
//     !CRYPT! / !CRYPTEX! / !CRYPTEX3! 三种格式）
//
// 单元测试的期望值全部由参考实现（unicrypto 运行时）生成。
package winhash

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode/utf16"

	"gyhost/internal/i18n"
)

// ---- 固定密钥/IV（与参考实现一致） ----

// gpAESKey 是 Group Policy 密码的固定 AES-256 密钥。
var gpAESKey = []byte{
	0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10,
	0x62, 0x0f, 0xfe, 0xe8, 0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90,
	0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b,
}

// vncDESKey 是 VNC 密码的固定 DES 密钥。
var vncDESKey = []byte{0xe8, 0x4a, 0xd6, 0x60, 0xc4, 0x72, 0x1a, 0xe0}

// tmKey1/tmKey2 是 !CRYPT! 格式构建密钥用的两个固定字符串。
var tmKey1 = []byte("Windows7621673NT")
var tmKey2 = []byte("Virus3761267Trend")

// errBadB64 表示不是合法的 base64。
var errBadB64 = errors.New(i18n.T("winhash.err.op_badbase64"))

// errUnsupported 表示加密格式不受支持（如 !CRYPTNG!）。
var errUnsupported = errors.New(i18n.T("winhash.err.op_unsupported"))

// utf16LEDecode 把 UTF-16LE 字节序列解码为字符串。
func utf16LEDecode(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-len(b)%2]
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return string(utf16.Decode(u))
}

// pkcs7Unpad 去掉 PKCS#7 填充并校验填充字节。
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New(i18n.T("winhash.err.op_baddata"))
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New(i18n.T("winhash.err.op_baddata"))
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, errors.New(i18n.T("winhash.err.op_baddata"))
		}
	}
	return data[:len(data)-padLen], nil
}

// aesCBCDecrypt 用 AES-256-CBC 解密（不做填充处理，由调用方负责）。
func aesCBCDecrypt(key, iv, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(data)%block.BlockSize() != 0 {
		return nil, errors.New(i18n.T("winhash.err.op_baddata"))
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

// GPPassword 解密 Group Policy 中存储的密码。
//
// 输入为 base64 编码的密文；算法与参考实现一致：AES-256-CBC 固定密钥、
// 零 IV，PKCS#7 去填充，结果按 UTF-16LE 解码。
func GPPassword(encB64 string) (string, error) {
	// 复刻参考实现的 base64 补全逻辑
	pad := len(encB64) % 4
	switch pad {
	case 1:
		encB64 = encB64[:len(encB64)-1]
	case 2, 3:
		encB64 += strings.Repeat("=", 4-pad)
	}
	enc, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		return "", fmt.Errorf("%w: %s", errBadB64, err)
	}
	dec, err := aesCBCDecrypt(gpAESKey, make([]byte, 16), enc)
	if err != nil {
		return "", err
	}
	plain, err := pkcs7Unpad(dec, aes.BlockSize)
	if err != nil {
		return "", err
	}
	return utf16LEDecode(plain), nil
}

// VNCDecrypt 解密 VNC 存储的密码。
//
// 输入为十六进制密文（或直接是密码串，参考实现无法按 hex 解析时原样使用）；
// 算法：DES-CBC 固定密钥、零 IV，去掉尾部 \x00 后解码。
func VNCDecrypt(enc string) (string, error) {
	var data []byte
	if b, err := hex.DecodeString(enc); err == nil {
		data = b
	} else {
		data = []byte(enc)
	}
	block, err := des.NewCipher(vncDESKey)
	if err != nil {
		return "", err
	}
	if len(data)%block.BlockSize() != 0 {
		return "", errors.New(i18n.T("winhash.err.op_baddata"))
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, make([]byte, 8)).CryptBlocks(out, data)
	out = bytes.TrimRight(out, "\x00")
	return string(out), nil
}

// TrendmicroDecrypt 解密 TrendMicro OfficeScan 配置中的密码。
//
// 支持 !CRYPT! / !CRYPTEX! / !CRYPTEX3! 三种前缀；!CRYPTNG! 明确报不支持。
func TrendmicroDecrypt(enc string) (string, error) {
	switch {
	case strings.HasPrefix(enc, "!CRYPT!"):
		return TrendmicroCrypt(enc[len("!CRYPT!"):])
	case strings.HasPrefix(enc, "!CRYPTEX!"):
		return TrendmicroCryptex(enc[len("!CRYPTEX!"):])
	case strings.HasPrefix(enc, "!CRYPTEX3!"):
		return TrendmicroCryptex(enc[len("!CRYPTEX3!"):])
	case strings.HasPrefix(enc, "!CRYPTNG!"):
		return "", errUnsupported
	default:
		return "", errors.New(i18n.Tf("winhash.err.op_unknown_prefix", enc))
	}
}

// TrendmicroCryptex 解密 !CRYPTEX! / !CRYPTEX3! 格式。
//
// AES-256-CBC 固定密钥/IV，去掉末尾的 PKCS#7 填充（长度取最后一个字节），
// 丢弃前 3 个字节的版本头，按 UTF-8 解码。
func TrendmicroCryptex(hexStr string) (string, error) {
	enc, err := hex.DecodeString(hexStr)
	if err != nil {
		return "", fmt.Errorf("%s: %w", hexStr, err)
	}
	dec, err := aesCBCDecrypt(tmCryptexKey, tmCryptexIV, enc)
	if err != nil {
		return "", err
	}
	// 参考实现：dec = dec[:-dec[-1]]
	if len(dec) == 0 {
		return "", errors.New(i18n.T("winhash.err.op_baddata"))
	}
	padLen := int(dec[len(dec)-1])
	if padLen < 1 || padLen > len(dec) {
		return "", errors.New(i18n.T("winhash.err.op_baddata"))
	}
	dec = dec[:len(dec)-padLen]
	if len(dec) < 3 {
		return "", errors.New(i18n.T("winhash.err.op_baddata"))
	}
	return string(dec[3:]), nil
}

// TrendmicroCrypt 解密 !CRYPT! 格式。
//
// 参考实现把解密结果当作「0..255 码点组成的字符串」处理：blocklen 按字符截断、
// CRC 按 UTF-8 编码后的字节计算、首个串剥掉前 3 个字符。这里用 []rune 等价复刻，
// 返回的 string 与参考实现的 str 逐字符一致（含可能出现的非 ASCII 字符）。
func TrendmicroCrypt(encdata string) (string, error) {
	tablex := make([]int, 768)
	tmCrypt1(tablex, tmBuildKey(tmKey1, tmKey2))

	var results []rune
	multistr := 0
	for len(encdata) > 0 {
		multistr++
		if encdata[0] == '!' {
			encdata = encdata[1:]
		}
		// 首字符是块数（0-9）
		blocks := int(encdata[0] - '0')
		if blocks < 1 || len(encdata) < 3 {
			return "", errors.New(i18n.T("winhash.err.op_baddata"))
		}
		blocklen, err := hex.DecodeString(encdata[1:3])
		if err != nil || len(blocklen) != 1 {
			return "", errors.New(i18n.T("winhash.err.op_baddata"))
		}
		blen := int(blocklen[0])
		encdata = encdata[3:]
		if len(encdata) < blocks*16 {
			return "", errors.New(i18n.T("winhash.err.op_baddata"))
		}

		// 逐块解密：每 16 个 hex 字符 -> 8 字节 -> 8 个码点
		var res []rune
		for i := 0; i < blocks*16; i += 16 {
			blockdata, err := hex.DecodeString(encdata[i : i+16])
			if err != nil {
				return "", errors.New(i18n.T("winhash.err.op_baddata"))
			}
			res = append(res, tmCrypt2(tablex, blockdata, false)...)
		}
		encdata = encdata[blocks*16:]

		if len(res) > blen {
			res = res[:blen]
		}

		// CRC：0x4f627a3b 依次异或每个 4 字节小端 uint32（覆盖 4 字节对齐的头部）
		if len(encdata) < 8 {
			return "", errors.New(i18n.T("winhash.err.op_baddata"))
		}
		rescrc, err := hex.DecodeString(encdata[:8])
		if err != nil || len(rescrc) != 4 {
			return "", errors.New(i18n.T("winhash.err.op_baddata"))
		}
		encdata = encdata[8:]

		crcblocklen := (blen / 4) * 4
		crc := uint32(0x4f627a3b)
		utf8bytes := runesToUTF8(res)
		if len(utf8bytes) > crcblocklen {
			utf8bytes = utf8bytes[:crcblocklen]
		}
		for i := 0; i+4 <= len(utf8bytes); i += 4 {
			crc ^= binary.LittleEndian.Uint32(utf8bytes[i:])
		}

		if crc != binary.BigEndian.Uint32(rescrc) {
			res = append([]rune("!!!CRC MISMATCH!!!"), res...)
		}
		// 第一个串剥掉前 3 个字符（版本/长度标记）
		if multistr == 1 {
			if len(res) > 3 {
				res = res[3:]
			} else {
				res = nil
			}
		}
		results = append(results, res...)
	}
	return string(results), nil
}

// runesToUTF8 把码点序列按 UTF-8 编码为字节序列（与 Python str.encode('utf-8') 一致）。
func runesToUTF8(runes []rune) []byte {
	var buf bytes.Buffer
	for _, r := range runes {
		buf.WriteRune(r)
	}
	return buf.Bytes()
}

// tmBuildKey 从两个固定字符串构建 8 字节密钥（复刻 trendmicro_build_key）。
func tmBuildKey(pwd1, pwd2 []byte) []byte {
	o := [4]int{513, 1027, 1541, 2055}
	idxa, idxb := 0, 0
	a, b := int(pwd1[0]), int(pwd2[0])
	x := 0x7f3b
	for i := 0; i < 4; i++ {
		if a == 0 && b == 0 {
			break
		}
		x ^= ((a | (b << 8)) ^ 0x6b2c) & 0xffff
		t := i
		if i == 1 {
			t = 2
		} else if i == 2 {
			t = 1
		}
		o[t] ^= x & 0xffff

		idxa++
		idxb++
		if idxa >= len(pwd1) {
			a = 0
		} else {
			a = int(pwd1[idxa])
		}
		if idxb >= len(pwd2) {
			b = 0
		} else {
			b = int(pwd2[idxb])
		}
	}
	out := make([]byte, 8)
	for i, v := range o {
		out[i*2] = byte(v)
		out[i*2+1] = byte(v >> 8)
	}
	return out
}

// tmCrypt1 展开密钥调度表 tablex（768 个 0/1 位）。
func tmCrypt1(tablex []int, key []byte) {
	tmp := make([]int, 0x38)
	for i := 0; i < 0x38; i++ {
		if key[tmC1Table1[i*2]]&tmC1Table1[i*2+1] != 0 {
			tmp[i] = 1
		}
	}
	c := 0
	for i := 0; i < 0x10; i++ {
		c += int(tmC1Table2[i])
		for j := 0; j < 0x30; j++ {
			t := int(tmC1Table3[j])
			r := 0
			if t >= 0x1c {
				r = 0x1c
				t -= 0x1c
			}
			t += c
			if t >= 0x1c {
				t -= 0x1c
			}
			t += r
			tablex[i*0x30+j] = tmp[t]
		}
	}
}

// tmCrypt2 解密一个 8 字节块，返回 8 个码点（0..255）。
//
// encdec 控制轮顺序：参考实现里 true 表示加密方向、false 表示解密方向，
// 本模块只用到解密方向（false）。
func tmCrypt2(tablex []int, blockdata []byte, encdec bool) []rune {
	tmp := make([]int, 0x60)
	tmp2 := make([]int, 0x30)

	for i := 0; i < 0x40; i++ {
		if blockdata[tmC2Table1[i*2]]&tmC2Table1[i*2+1] != 0 {
			tmp[i] = 1
		}
	}

	for i := 0; i < 0x10; i++ {
		bck := append([]int(nil), tmp[0x20:0x40]...)
		t := 0
		if encdec {
			t = i
		} else {
			t = 0xf - i
		}
		for j := 0; j < 0x30; j++ {
			tmp2[j] = tmp[0x20+tmC2Table2[j]] ^ tablex[t*0x30+j]
		}
		for j := 0; j < 8; j++ {
			t = j * 6
			c := (tmp2[t] << 5) | (tmp2[t+1] << 3) | (tmp2[t+2] << 2) | (tmp2[t+3] << 1) | tmp2[t+4] | (tmp2[t+5] << 4)
			c = int(tmC2Table3[(j<<6)+c])
			t = j << 2
			tmp[0x40+t] = (c >> 3) & 1
			tmp[0x41+t] = (c >> 2) & 1
			tmp[0x42+t] = (c >> 1) & 1
			tmp[0x43+t] = c & 1
		}
		for j := 0; j < 0x20; j++ {
			tmp[0x20+j] = tmp[j] ^ tmp[0x40+tmC2Table4[j]]
		}
		tmp = append(append([]int(nil), bck...), tmp[0x20:]...)
	}

	bck := append([]int(nil), tmp[0x20:0x40]...)
	tmp = append(append(append([]int(nil), tmp[:0x20]...), tmp[:0x20]...), tmp[0x40:]...)
	tmp = append(append([]int(nil), bck...), tmp[0x20:]...)

	tdata := make([]rune, 8)
	t := 0
	for i := 0; i < 8; i++ {
		var v byte
		for j := 1; j <= 0x80; j *= 2 {
			if tmp[tmC2Table5[t]] != 0 {
				v |= byte(j)
			}
			t++
		}
		tdata[i] = rune(v)
	}
	return tdata
}

// ofscanLine 是 ofscan.ini 中的一条加密配置。
type ofscanLine struct {
	name string
	enc  string
}

// ofscanLinePattern 匹配 "key= !CRYPT...值" 形式的行。
var ofscanLinePattern = regexp.MustCompile(`^([^=]+?)=\s*((!CRYPTEX!|!CRYPT!|!CRYPTEX3!|!CRYPTNG!)[^=]+)$`)

// OfscanDecryptData 解密 ofscan.ini 文件或单条加密串。
//
// 输入是文件路径时按行解析（latin-1 编码，与参考实现一致）；否则当作
// 单条加密串处理（输出名为 RESULT:）。返回 "名称: 明文" 对列表，
// 单条解密失败时给出 "Failed to decrypt: ..." 结果而不是中断。
func OfscanDecryptData(dataOrPath string) ([]OfscanResult, error) {
	var lines []ofscanLine
	if st, err := os.Stat(dataOrPath); err == nil && !st.IsDir() {
		content, err := os.ReadFile(dataOrPath)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.op_read"), err)
		}
		for _, line := range strings.Split(string(content), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			m := ofscanLinePattern.FindStringSubmatch(line)
			if m != nil {
				lines = append(lines, ofscanLine{name: m[1], enc: m[2]})
			}
		}
	} else {
		lines = []ofscanLine{{name: "RESULT:", enc: dataOrPath}}
	}

	results := make([]OfscanResult, 0, len(lines))
	for _, l := range lines {
		dec, err := TrendmicroDecrypt(l.enc)
		if err != nil {
			results = append(results, OfscanResult{
				Name: l.name,
				Value: i18n.Tf("winhash.err.op_failed",
					l.enc, err),
			})
			continue
		}
		// 第二层：解密结果仍以 !CRYPTEX! 开头时再解一次（参考实现行为）
		if strings.HasPrefix(dec, "!CRYPTEX!") {
			if dec2, err2 := TrendmicroDecrypt(dec); err2 == nil {
				dec = dec2
			}
		}
		results = append(results, OfscanResult{Name: l.name, Value: dec})
	}
	return results, nil
}

// OfscanResult 是一条 ofscan 解密结果。
type OfscanResult struct {
	Name  string // 配置名
	Value string // 明文（解密失败时为错误说明）
}
