// Package winhash 实现 Windows 密码哈希计算（对齐 pypykatz 的 winhash 模块）。
//
// 参考实现：pypykatz/pypykatz/utils/crypto/winhash.py（Tamas Jos / @skelsec）。
// 各算法的输入/输出与参考实现逐字节一致，单元测试的期望值全部由参考实现生成。
//
// 覆盖的算法：
//   - LM         LAN Manager 哈希（旧式弱哈希，ASCII 大写 + DES）
//   - NT         NT 哈希（MD4(password 的 UTF-16LE 编码)）
//   - NTLMv2     由 用户名(大写)+域名 与 NT 哈希派生的 NTLMv2 响应密钥
//   - DCC        Domain Cached Credentials v1（m$cache 1）
//   - DCC2       Domain Cached Credentials v2（m$cache 2，迭代默认 10240）
//   - NetNTLMv2  NTLMv2 网络认证响应（Responder / hashcat -m 5600 格式）
package winhash

import (
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/md4"

	"gyhost/internal/i18n"
)

// 算法所需的固定常量（与参考实现一致）。
var (
	// lmSecret 是 LM 哈希的 DES 加密明文常量。
	lmSecret = []byte("KGS!@#$%")
	// emptyLM 空密码的 LM 哈希（固定值，参考实现直接返回）。
	emptyLM = []byte{0xaa, 0xd3, 0xb4, 0x35, 0xb5, 0x14, 0x04, 0xee, 0xaa, 0xd3, 0xb4, 0x35, 0xb5, 0x14, 0x04, 0xee}
)

// errNotASCII 表示密码经大写后仍含非 ASCII 字符（LM 只能处理 ASCII）。
var errNotASCII = errors.New(i18n.T("winhash.err.not_ascii"))

// errBadHex 表示挑战值/Blob 不是合法的十六进制。
var errBadHex = errors.New(i18n.T("winhash.err.bad_hex"))

// utf16LE 把字符串编码为 UTF-16LE 字节序列（与 Python 的 encode('utf-16-le') 一致）。
func utf16LE(s string) []byte {
	runes := utf16.Encode([]rune(s))
	buf := make([]byte, 0, len(runes)*2)
	for _, r := range runes {
		buf = append(buf, byte(r), byte(r>>8))
	}
	return buf
}

// expandDESKey 把 7 字节密钥扩展为 8 字节 DES 密钥。
//
// 与 unicrypto 的 expand_DES_key 一致：按位序重组为 8 个 7 位片段，
// 每个片段左移 1 位（最低位补 0，不写奇偶校验位）。
func expandDESKey(key []byte) []byte {
	k := make([]byte, 7)
	copy(k, key)
	out := make([]byte, 8)
	out[0] = ((k[0] >> 1) & 0x7f) << 1
	out[1] = ((k[0]&0x01)<<6 | ((k[1] >> 2) & 0x3f)) << 1
	out[2] = ((k[1]&0x03)<<5 | ((k[2] >> 3) & 0x1f)) << 1
	out[3] = ((k[2]&0x07)<<4 | ((k[3] >> 4) & 0x0f)) << 1
	out[4] = ((k[3]&0x0f)<<3 | ((k[4] >> 5) & 0x07)) << 1
	out[5] = ((k[4]&0x1f)<<2 | ((k[5] >> 6) & 0x03)) << 1
	out[6] = ((k[5]&0x3f)<<1 | ((k[6] >> 7) & 0x01)) << 1
	out[7] = (k[6] & 0x7f) << 1
	return out
}

// desEncrypt 用 8 字节密钥对 8 字节明文做 DES 加密。
func desEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, block.BlockSize())
	block.Encrypt(out, plaintext)
	return out, nil
}

// LM 计算 LAN Manager 哈希（16 字节）。
//
// 算法（与参考实现一致）：
//  1. 密码转大写、按 ASCII 编码，右侧补 0 至 14 字节（超长取前 14 字节）
//  2. 拆成两个 7 字节块，各扩展为 8 字节 DES 密钥
//  3. 分别用 KGS!@#$% 加密后拼接
//
// 密码含非 ASCII 字符时报错（LM 是 ASCII 时代的算法）。
func LM(password string) ([]byte, error) {
	if password == "" {
		out := make([]byte, len(emptyLM))
		copy(out, emptyLM)
		return out, nil
	}

	upper := strings.ToUpper(password)
	// Python 的 .encode('ascii') 对非 ASCII 直接抛异常，这里对齐该行为
	for i := 0; i < len(upper); i++ {
		if upper[i] > 0x7f {
			r, _ := utf8.DecodeRuneInString(upper[i:])
			return nil, fmt.Errorf("%w: %q", errNotASCII, r)
		}
	}
	raw := []byte(upper)
	if len(raw) > 14 {
		raw = raw[:14]
	}
	padded := make([]byte, 0, 14)
	padded = append(padded, raw...)
	for len(padded) < 14 {
		padded = append(padded, 0)
	}

	first, err := desEncrypt(expandDESKey(padded[:7]), lmSecret)
	if err != nil {
		return nil, err
	}
	second, err := desEncrypt(expandDESKey(padded[7:]), lmSecret)
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

// NT 计算 NT 哈希（MD4(password 的 UTF-16LE 编码)）。
func NT(password string) ([]byte, error) {
	h := md4.New()
	h.Write(utf16LE(password))
	return h.Sum(nil), nil
}

// NTLMV2Key 计算 NTLMv2 响应密钥（HMAC-MD5）。
//
// 消息为 (用户名大写 + 域名) 的 UTF-16LE 编码，密钥为 NT 哈希。
// 注意：域名不做大写处理，与参考实现一致。
func NTLMV2Key(username, domain, password string) ([]byte, error) {
	nt, err := NT(password)
	if err != nil {
		return nil, err
	}
	message := utf16LE(strings.ToUpper(username) + domain)
	mac := hmac.New(md5.New, nt)
	mac.Write(message)
	return mac.Sum(nil), nil
}

// DCC1 计算 Domain Cached Credentials v1（m$cache 1）。
//
// 即 MD4(NT 哈希 + 用户名小写 的 UTF-16LE 编码)。
func DCC1(username, password string) ([]byte, error) {
	nt, err := NT(password)
	if err != nil {
		return nil, err
	}
	h := md4.New()
	h.Write(nt)
	h.Write(utf16LE(strings.ToLower(username)))
	return h.Sum(nil), nil
}

// DCC2 计算 Domain Cached Credentials v2（m$cache 2）。
//
// 即 PBKDF2-HMAC-SHA1(密码=DCC1 结果, 盐=用户名小写的 UTF-16LE 编码,
// 迭代=iterations, 派生 16 字节)。迭代次数取自注册表
// HKEY_LOCAL_MACHINE\SECURITY\Cache\NL$IterationCount，默认 10240。
//
// 注意：底层 PRF 是 SHA1 而非 MD5——unicrypto 的 pbkdf2 默认 digestmod
// 就是 hashlib.sha1，Windows 的 NL$ 缓存算法本身也是 SHA1，两者一致。
func DCC2(username, password string, iterations int) ([]byte, error) {
	dcc1, err := DCC1(username, password)
	if err != nil {
		return nil, err
	}
	salt := utf16LE(strings.ToLower(username))
	return pbkdf2.Key(sha1.New, string(dcc1), salt, iterations, 16)
}

// NetNTLMV2 计算 NTLMv2 网络认证响应（Responder / hashcat -m 5600）。
//
// challenge 与 blob 为十六进制字符串，先各自解码再拼接后
// 用 NTLMv2 响应密钥做 HMAC-MD5。非法十六进制时报错。
func NetNTLMV2(username, password, domain, challengeHex, blobHex string) ([]byte, error) {
	key, err := NTLMV2Key(username, domain, password)
	if err != nil {
		return nil, err
	}
	challenge, err := hex.DecodeString(challengeHex)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", errBadHex, challengeHex)
	}
	blob, err := hex.DecodeString(blobHex)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", errBadHex, blobHex)
	}
	mac := hmac.New(md5.New, key)
	mac.Write(challenge)
	mac.Write(blob)
	return mac.Sum(nil), nil
}
