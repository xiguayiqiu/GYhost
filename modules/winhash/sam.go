// Package winhash 的 SAM/SYSTEM 注册表凭证提取（对齐 pypykatz 的 registry 模块）。
//
// 参考实现：pypykatz/registry/sam/sam.py、registry/system/system.py（含 aiowinreg
// hive 解析）。流程：SYSTEM 提供 bootkey → SAM 用 bootkey 派生 hashed bootkey，
// 再逐个账户解密 NT/LM 哈希。单元测试期望值由参考实现生成。
package winhash

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"gyhost/internal/i18n"
	"gyhost/internal/winreg"
)

// SAMSecret 是一个本地账户的 SAM 凭证。
type SAMSecret struct {
	User string
	RID  int
	NT   string
	LM   string
}

// SystemInfo 是 SYSTEM hive 提取的信息。
type SystemInfo struct {
	CurrentControlSet string
	BootKey           string
	MachineName       string
}

// SAMResult 是一次 SAM+SYSTEM 解析的结果。
type SAMResult struct {
	MachineName       string
	CurrentControlSet string
	BootKey           string
	HBootKey          string
	MachineSID        string
	Users             []SAMSecret
}

// SystemHive 解析 SYSTEM hive。
func SystemHive(data []byte) (*SystemInfo, error) {
	hive, err := winreg.Open(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sys_open"), err)
	}
	si := &SystemInfo{}

	// 当前 controlset
	val, err := hiveValue(hive, "Select\\Current")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sys_current"), err)
	}
	ccs := binary.LittleEndian.Uint32(val)
	si.CurrentControlSet = fmt.Sprintf("ControlSet%03d", ccs)

	// bootkey：四个 LSA 键的 class 属性按 transforms 重排
	transforms := []int{8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7}
	var bootkeyObf string
	for _, k := range []string{"JD", "Skew1", "GBG", "Data"} {
		keyPath := fmt.Sprintf("%s\\Control\\Lsa\\%s", si.CurrentControlSet, k)
		key, err := hive.FindKey(keyPath)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sys_lsa"), err)
		}
		cls, err := hive.GetClass(key)
		if err != nil {
			return nil, err
		}
		bootkeyObf += cls
	}
	obfBytes, err := hex.DecodeString(bootkeyObf)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sys_bootkey"), err)
	}
	if len(obfBytes) != 16 {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sys_bootkey"), err)
	}
	bootkey := make([]byte, 16)
	for i := range transforms {
		bootkey[i] = obfBytes[transforms[i]]
	}
	si.BootKey = hex.EncodeToString(bootkey)

	// 机器名
	if name, err := systemMachineName(hive, si.CurrentControlSet); err == nil {
		si.MachineName = name
	}
	return si, nil
}

// systemMachineName 读取 ComputerName 值。
func systemMachineName(hive *winreg.Hive, ccs string) (string, error) {
	keyPath := fmt.Sprintf("%s\\Control\\ComputerName\\ComputerName", ccs)
	key, err := hive.FindKey(keyPath)
	if err != nil {
		return "", err
	}
	_, data, err := hive.GetValue(key, "ComputerName")
	if err != nil {
		return "", err
	}
	name := decodeUTF16LEString(data)
	return strings.TrimRight(name, "\x00"), nil
}

// hiveValue 读取 hive 中 keyPath 下的命名值。
//
// keyPath 形如 "Select\Current"：键 = "Select"，值名 = "Current"。
func hiveValue(hive *winreg.Hive, keyPath string) ([]byte, error) {
	idx := strings.LastIndex(keyPath, "\\")
	if idx < 0 {
		return nil, errors.New(i18n.T("winhash.err.sys_data"))
	}
	keyName := keyPath[:idx]
	valueName := keyPath[idx+1:]
	key, err := hive.FindKey(keyName)
	if err != nil {
		return nil, err
	}
	_, data, err := hive.GetValue(key, valueName)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// SAM 解析所需的固定常量（与参考实现一致）。
var (
	samQWERTY  = []byte("!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\x00")
	samDigits  = []byte("0123456789012345678901234567890123456789\x00")
	samNTConst = []byte("NTPASSWORD\x00")
	samLMConst = []byte("LMPASSWORD\x00")
)

// SAMHive 解析 SAM hive（需要 SYSTEM 的 bootkey），返回全部账户哈希。
func SAMHive(data []byte, bootkey []byte) (*SAMResult, error) {
	hive, err := winreg.Open(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sam_open"), err)
	}
	res := &SAMResult{}

	// ---- hashed bootkey ----
	hbk, err := samHBootKey(hive, bootkey)
	if err != nil {
		return nil, err
	}
	res.HBootKey = hex.EncodeToString(hbk)

	// ---- machine SID ----
	if sid, err := samMachineSID(hive); err == nil {
		res.MachineSID = sid
	}

	// ---- 账户 ----
	rids, err := hive.EnumKey("SAM\\Domains\\Account\\Users")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sam_users"), err)
	}
	for _, rid := range rids {
		if rid == "Names" {
			continue
		}
		keyPath := fmt.Sprintf("SAM\\Domains\\Account\\Users\\%s", rid)
		key, err := hive.FindKey(keyPath)
		if err != nil {
			continue
		}
		_, uacData, err := hive.GetValue(key, "V")
		if err != nil {
			continue
		}
		uac := parseUserAccountV(uacData)
		if uac == nil {
			continue
		}

		ntHash := "31d6cfe0d16ae931b73c59d7e0c089c0"
		lmHash := "aad3b435b51404eeaad3b435b51404ee"
		if uac.NT != nil {
			if len(uac.NT.data) > 0 || len(uac.NT.hash) > 0 {
				if h, err := decryptSAMHash(rid, uac.NT, hbk, samNTConst); err == nil {
					ntHash = hex.EncodeToString(h)
				}
			}
		}
		if uac.LM != nil {
			if len(uac.LM.data) > 0 || len(uac.LM.hash) > 0 {
				if h, err := decryptSAMHash(rid, uac.LM, hbk, samLMConst); err == nil {
					lmHash = hex.EncodeToString(h)
				}
			}
		}

		ridInt := 0
		fmt.Sscanf(rid, "%x", &ridInt)
		res.Users = append(res.Users, SAMSecret{
			User: uac.name,
			RID:  ridInt,
			NT:   ntHash,
			LM:   lmHash,
		})
	}
	return res, nil
}

// samHash 是一个加密的 NT/LM 哈希。
type samHash struct {
	isAES bool
	hash  []byte // RC4 格式的密文（16 字节）
	salt  []byte // AES 格式的盐
	data  []byte // AES 格式的密文
}

// samHBootKey 派生 hashed bootkey（对应 sam.py get_HBoot_key）。
func samHBootKey(hive *winreg.Hive, bootkey []byte) ([]byte, error) {
	key, err := hive.FindKey("SAM\\Domains\\Account")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sam_f"), err)
	}
	_, fData, err := hive.GetValue(key, "F")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("winhash.err.sam_f"), err)
	}
	// DOMAIN_ACCOUNT_F：前 104 字节固定头，之后 marker 决定 key 结构
	if len(fData) < 105 {
		return nil, errors.New(i18n.T("winhash.err.sam_data"))
	}
	marker := fData[104]
	switch marker {
	case 0x01: // SAM_KEY_DATA（RC4 方式）
		if len(fData) < 104+60 {
			return nil, errors.New(i18n.T("winhash.err.sam_data"))
		}
		salt := fData[108:124]
		keyData := fData[124:140]
		checksum := fData[140:156]
		rc4Key := md5Sum(append(append(append(salt, samQWERTY...), bootkey...), samDigits...))
		hashed := rc4Xor(rc4Key, append(keyData, checksum...))
		// 校验 checksum
		calc := md5Sum(append(append(append(hashed[:16], samDigits...), hashed[:16]...), samQWERTY...))
		if !bytesEqual(calc, hashed[16:]) {
			return nil, errors.New(i18n.T("winhash.err.sam_checksum"))
		}
		return hashed, nil
	case 0x02: // SAM_KEY_DATA_AES（AES 方式）
		if len(fData) < 104+32 {
			return nil, errors.New(i18n.T("winhash.err.sam_data"))
		}
		dataLen := int(binary.LittleEndian.Uint32(fData[116:120]))
		salt := fData[120:136]
		if 136+dataLen > len(fData) {
			return nil, errors.New(i18n.T("winhash.err.sam_data"))
		}
		return aesCBCDecryptRaw(bootkey, salt, fData[136:136+dataLen])
	default:
		return nil, errors.New(i18n.T("winhash.err.sam_data"))
	}
}

// samMachineSID 从 SAM Domains\Account\V 提取机器 SID。
func samMachineSID(hive *winreg.Hive) (string, error) {
	key, err := hive.FindKey("SAM\\Domains\\Account")
	if err != nil {
		return "", err
	}
	_, vData, err := hive.GetValue(key, "V")
	if err != nil {
		return "", err
	}
	if len(vData) < 12 {
		return "", errors.New(i18n.T("winhash.err.sam_data"))
	}
	uac := vData[len(vData)-12:]
	p1 := binary.LittleEndian.Uint32(uac[0:4])
	p2 := binary.LittleEndian.Uint32(uac[4:8])
	p3 := binary.LittleEndian.Uint32(uac[8:12])
	return fmt.Sprintf("S-1-5-21-%d-%d-%d", p1, p2, p3), nil
}

// ridToKey 由 RID 构造两个 DES 密钥（对应 sam.py rid_to_key）。
func ridToKey(rid string) ([]byte, []byte) {
	ridInt := 0
	fmt.Sscanf(rid, "%x", &ridInt)
	key := make([]byte, 4)
	binary.LittleEndian.PutUint32(key, uint32(ridInt))
	key1 := []byte{key[0], key[1], key[2], key[3], key[0], key[1], key[2]}
	key2 := []byte{key[3], key[0], key[1], key[2], key[3], key[0], key[1]}
	return expandDESKey(key1), expandDESKey(key2)
}

// decryptSAMHash 解密一个账户的 NT/LM 哈希。
func decryptSAMHash(rid string, h *samHash, hashedBootkey []byte, constant []byte) ([]byte, error) {
	key1, key2 := ridToKey(rid)

	var encrypted []byte
	switch {
	case !h.isAES:
		rc4Key := md5Sum(append(append(hashedBootkey[:16], ridLE(rid)...), constant...))
		encrypted = rc4Xor(rc4Key, h.hash)
	default:
		dec, err := aesCBCDecryptRaw(hashedBootkey[:16], h.salt, h.data)
		if err != nil {
			return nil, err
		}
		if len(dec) < 16 {
			return nil, errors.New(i18n.T("winhash.err.sam_data"))
		}
		encrypted = dec[:16]
	}

	block1, err := des.NewCipher(key1)
	if err != nil {
		return nil, err
	}
	block2, err := des.NewCipher(key2)
	if err != nil {
		return nil, err
	}
	half1 := make([]byte, 8)
	half2 := make([]byte, 8)
	block1.Decrypt(half1, encrypted[:8])
	block2.Decrypt(half2, encrypted[8:16])
	return append(half1, half2...), nil
}

// ridLE 返回 RID 的 4 字节小端。
func ridLE(rid string) []byte {
	ridInt := 0
	fmt.Sscanf(rid, "%x", &ridInt)
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(ridInt))
	return out
}

// userAccountV 是解析出的账户 V 值。
type userAccountV struct {
	name string
	NT   *samHash
	LM   *samHash
}

// parseUserAccountV 解析 USER_ACCOUNT_V 结构。
//
// 结构：12 字节 unknown + 若干 offset/length 对（头部固定 204 字节），
// 之后是字符串数据区。NT/LM 哈希的格式由 NT 哈希处第 3 字节决定
// （0x01 = 旧 RC4 格式，否则 = AES 格式）。
func parseUserAccountV(data []byte) *userAccountV {
	if len(data) < 204 {
		return nil
	}
	const dataBase = 204
	u := &userAccountV{}
	of := func(offset int) (int, int) { // 从固定头部偏移取 offset/length
		o := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
		l := int(binary.LittleEndian.Uint32(data[offset+4 : offset+8]))
		return o, l
	}

	// 各字段偏移（与参考实现读取顺序一致）
	nameOff, nameLen := of(12)
	ntOff, ntLen := of(168)
	lmOff, lmLen := of(156)

	if nameLen > 0 && dataBase+nameOff+nameLen <= len(data) {
		u.name = decodeUTF16LEString(data[dataBase+nameOff : dataBase+nameOff+nameLen])
	}

	// NT/LM 哈希格式判定：NT 哈希数据体的第 3 字节（相对数据区）
	if ntLen > 0 {
		if dataBase+ntOff+2 < len(data) {
			marker := data[dataBase+ntOff+2]
			if marker == 0x01 {
				// 旧格式：SAM_HASH (20 字节)
				if ntLen == 20 && dataBase+ntOff+20 <= len(data) {
					u.NT = &samHash{isAES: false, hash: data[dataBase+ntOff+4 : dataBase+ntOff+20]}
				}
				if lmLen == 20 && dataBase+lmOff+20 <= len(data) {
					u.LM = &samHash{isAES: false, hash: data[dataBase+lmOff+4 : dataBase+lmOff+20]}
				}
			} else {
				// AES 格式
				if lmLen == 24 && dataBase+lmOff+24 <= len(data) {
					u.LM = parseSAMHashAES(data[dataBase+lmOff : dataBase+lmOff+24])
				}
				if dataBase+ntOff+ntLen <= len(data) {
					u.NT = parseSAMHashAES(data[dataBase+ntOff : dataBase+ntOff+ntLen])
				}
			}
		}
	}
	return u
}

// parseSAMHashAES 解析 SAM_HASH_AES 结构。
func parseSAMHashAES(b []byte) *samHash {
	if len(b) < 24 {
		return &samHash{isAES: true}
	}
	salt := append([]byte(nil), b[8:24]...)
	return &samHash{isAES: true, salt: salt, data: append([]byte(nil), b[24:]...)}
}

// ---- 加密辅助 ----

// md5Sum 计算 MD5 摘要。
func md5Sum(b []byte) []byte {
	h := md5.Sum(b)
	return h[:]
}

// rc4Xor 用 RC4 密钥流异或数据。
func rc4Xor(key, data []byte) []byte {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

// aesCBCDecryptRaw 用 AES-CBC 解密（不带填充处理，逐块）。
func aesCBCDecryptRaw(key, iv, data []byte) ([]byte, error) {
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

// decodeUTF16LEString 解码 UTF-16LE 字节为字符串（含代理对）。
func decodeUTF16LEString(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-len(b)%2]
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	var sb strings.Builder
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		if u[i] >= 0xd800 && u[i] <= 0xdbff && i+1 < len(u) && u[i+1] >= 0xdc00 && u[i+1] <= 0xdfff {
			r = 0x10000 + (rune(u[i])-0xd800)<<10 + (rune(u[i+1]) - 0xdc00)
			i++
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// bytesEqual 比较两个字节切片。
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
