// Package winreg 实现 Windows 注册表 hive（regf）的离线解析。
//
// 行为对齐 pypykatz 依赖的 aiowinreg 库（AIOWinRegHive）：
//   - 所有 cell offset 相对文件偏移 4096（数据区起始）
//   - nk 的子键/值列表/classname/sk 偏移指向 cell 头（含 4 字节 size 字段）
//   - vk 的数据偏移指向 cell 数据体（需 +4 跳过 size 头）
//   - 子键用 lf/lh/ri 记录定位，按 aiowinreg 的哈希/名字匹配逻辑查找
package winreg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// hiveStart 是数据区（第一个 hbin）在文件中的偏移。
const hiveStart = 4096

// Hive 是一个已解析的注册表 hive。
type Hive struct {
	data  []byte // 整个 hive 文件内容
	root  *NK    // 根键
	cells map[int]*cell
}

// Open 从字节切片解析一个注册表 hive。
func Open(data []byte) (*Hive, error) {
	if len(data) < hiveStart || !bytes.Equal(data[:4], []byte("regf")) {
		return nil, errors.New("not a registry hive (missing regf magic)")
	}
	h := &Hive{data: data, cells: map[int]*cell{}}
	root, err := h.searchRoot()
	if err != nil {
		return nil, err
	}
	h.root = root
	return h, nil
}

// cell 是一个注册表 cell（含解析后的数据体）。
type cell struct {
	size int32 // 原始 size 字段（负 = 已分配）
	data []byte
	typ  string // nk/vk/sk/lf/lh/ri/hr 或 ""
}

// loadCell 读取指定 offset（相对数据区）处的 cell。
func (h *Hive) loadCell(offset int) (*cell, error) {
	if c, ok := h.cells[offset]; ok {
		return c, nil
	}
	pos := hiveStart + offset
	if pos+4 > len(h.data) {
		return nil, fmt.Errorf("cell offset %#x out of range", offset)
	}
	raw := int32(binary.LittleEndian.Uint32(h.data[pos : pos+4]))
	if raw == 0 {
		return nil, nil // hbin 结束标记
	}
	if raw == 0x68626968 { // "hbin" magic 出现在 cell 位置，跳过
		return nil, nil
	}
	bodyLen := int(-raw) - 4
	if raw > 0 {
		bodyLen = int(raw) - 4
	}
	if bodyLen < 0 {
		bodyLen = 0
	}
	if pos+4+bodyLen > len(h.data) {
		return nil, fmt.Errorf("cell body out of range at %#x", offset)
	}
	body := h.data[pos+4 : pos+4+bodyLen]
	c := &cell{size: raw, data: body}
	if raw < 0 && len(body) >= 2 {
		typ := string(body[:2])
		switch typ {
		case "nk", "vk", "sk", "hr", "ri", "lh", "lf":
			c.typ = typ
		}
	}
	h.cells[offset] = c
	return c, nil
}

// nkKeyFlagRoot 是 nk 的 ROOT 标志位。
const nkKeyFlagRoot = 0x0004

// NK 是一个节点键。
type NK struct {
	Flags           uint16
	WriteTime       []byte
	SubkeyCntStable uint32
	SubkeyCnt       uint32
	OffsetLFStable  uint32
	OffsetLF        uint32
	ValueCnt        uint32
	OffsetValueList uint32
	OffsetSK        uint32
	OffsetClassname uint32
	NameLength      uint16
	ClassNameLength uint16
	Name            string
	ASCIIName       bool
	raw             []byte
}

// parseNK 解析 nk cell 数据体。
func parseNK(body []byte) (*NK, error) {
	if len(body) < 76 {
		return nil, errors.New("nk cell too short")
	}
	nk := &NK{
		Flags:           binary.LittleEndian.Uint16(body[2:4]),
		WriteTime:       append([]byte(nil), body[4:12]...),
		SubkeyCntStable: binary.LittleEndian.Uint32(body[20:24]),
		SubkeyCnt:       binary.LittleEndian.Uint32(body[24:28]),
		OffsetLFStable:  binary.LittleEndian.Uint32(body[28:32]),
		OffsetLF:        binary.LittleEndian.Uint32(body[32:36]),
		ValueCnt:        binary.LittleEndian.Uint32(body[36:40]),
		OffsetValueList: binary.LittleEndian.Uint32(body[40:44]),
		OffsetSK:        binary.LittleEndian.Uint32(body[44:48]),
		OffsetClassname: binary.LittleEndian.Uint32(body[48:52]),
		NameLength:      binary.LittleEndian.Uint16(body[72:74]),
		ClassNameLength: binary.LittleEndian.Uint16(body[74:76]),
	}
	if nk.NameLength > uint16(len(body)-76) {
		return nil, errors.New("nk name length out of range")
	}
	nameBytes := body[76 : 76+nk.NameLength]
	if nk.Flags&0x0020 != 0 { // ASCII_NAME
		nk.ASCIIName = true
		nk.Name = string(nameBytes)
	} else {
		nk.Name = decodeUTF16LE(nameBytes)
	}
	nk.raw = body
	return nk, nil
}

// VK 是一个值键。
type VK struct {
	NameLength uint16
	DataLength int32
	OffsetData uint32
	ValueType  uint32
	Flag       uint16
	Name       string
}

// parseVK 解析 vk cell 数据体。
func parseVK(body []byte) (*VK, error) {
	if len(body) < 20 {
		return nil, errors.New("vk cell too short")
	}
	vk := &VK{
		NameLength: binary.LittleEndian.Uint16(body[2:4]),
		DataLength: int32(binary.LittleEndian.Uint32(body[4:8])),
		OffsetData: binary.LittleEndian.Uint32(body[8:12]),
		ValueType:  binary.LittleEndian.Uint32(body[12:16]),
		Flag:       binary.LittleEndian.Uint16(body[16:18]),
	}
	if vk.NameLength > uint16(len(body)-20) {
		return nil, errors.New("vk name length out of range")
	}
	// vk 的 name 以单字节存储（aiowinreg 用 decode() 即 UTF-8 读取）
	vk.Name = string(body[20 : 20+vk.NameLength])
	return vk, nil
}

// hashRecord 是 lf/lh/ri 中的一条子键定位记录。
type hashRecord struct {
	offsetNK uint32
	hashData []byte
}

// parseHashList 解析 lf/lh/ri cell 数据体。
func parseHashList(body []byte, n int) []hashRecord {
	recs := make([]hashRecord, 0, n)
	for i := 0; i < n && 8*i+8 <= len(body); i++ {
		recs = append(recs, hashRecord{
			offsetNK: binary.LittleEndian.Uint32(body[8*i : 8*i+4]),
			hashData: append([]byte(nil), body[8*i+4:8*i+8]...),
		})
	}
	return recs
}

// searchRoot 从第一个 hbin 开始扫描，寻找 ROOT 标志的 nk。
func (h *Hive) searchRoot() (*NK, error) {
	hbinOffset := hiveStart
	for hbinOffset < len(h.data) {
		if hbinOffset+32 > len(h.data) {
			break
		}
		hbinNext := binary.LittleEndian.Uint32(h.data[hbinOffset+8 : hbinOffset+12])
		// 遍历 hbin 内的 cells
		pos := hbinOffset + 32
		for {
			if pos+4 > len(h.data) {
				break
			}
			raw := int32(binary.LittleEndian.Uint32(h.data[pos : pos+4]))
			if raw == 0 {
				break
			}
			if raw == 0x68626968 { // hbin 头误判，跳过 32 字节
				pos += 32
				continue
			}
			bodyLen := int(-raw) - 4
			if raw > 0 {
				bodyLen = int(raw) - 4
			}
			if bodyLen < 0 {
				break
			}
			if pos+4+bodyLen > len(h.data) {
				break
			}
			body := h.data[pos+4 : pos+4+bodyLen]
			if len(body) >= 2 && string(body[:2]) == "nk" {
				nk, err := parseNK(body)
				if err == nil && nk.Flags&nkKeyFlagRoot != 0 {
					return nk, nil
				}
			}
			pos += 4 + bodyLen
		}
		if hbinNext == 0 {
			break
		}
		hbinOffset += int(hbinNext)
	}
	return nil, errors.New("could not find root key")
}

// getCell 读取 cell 并返回解析后的数据体。
func (h *Hive) getCell(offset uint32) ([]byte, error) {
	c, err := h.loadCell(int(offset))
	if err != nil || c == nil {
		return nil, err
	}
	return c.data, nil
}

// getNK 读取 offset 处的 nk。
func (h *Hive) getNK(offset uint32) (*NK, error) {
	body, err := h.getCell(offset)
	if err != nil {
		return nil, err
	}
	return parseNK(body)
}

// findSubkey 在 parent 下查找名为 keyName 的子键（不区分大小写，同 aiowinreg）。
func (h *Hive) findSubkey(parent *NK, keyName string) (*NK, error) {
	if parent.OffsetLFStable == 0 || parent.SubkeyCntStable == 0 {
		return nil, nil
	}
	body, err := h.getCell(parent.OffsetLFStable)
	if err != nil {
		return nil, err
	}
	if len(body) < 4 {
		return nil, nil
	}
	typ := string(body[:2])
	switch typ {
	case "ri":
		cnt := int(binary.LittleEndian.Uint16(body[2:4]))
		for _, hr := range parseHashList(body[4:], cnt) {
			if res := h.findSubkeyRec(hr, keyName); res != nil {
				return res, nil
			}
		}
	case "lf", "lh":
		cnt := int(binary.LittleEndian.Uint16(body[2:4]))
		recs := parseHashList(body[4:], cnt)
		for _, off := range keyOffsets(typ, recs, keyName) {
			nk, err := h.getNK(off)
			if err == nil && strings.EqualFold(nk.Name, keyName) {
				return nk, nil
			}
		}
	}
	return nil, nil
}

// findSubkeyRec 递归处理 lf/lh/ri 的 hash record（对应 aiowinreg.__find_subkey）。
func (h *Hive) findSubkeyRec(hr hashRecord, keyName string) *NK {
	for i := 0; i < 255; i++ {
		body, err := h.getCell(hr.offsetNK)
		if err != nil || len(body) < 2 {
			return nil
		}
		switch string(body[:2]) {
		case "hr":
			// hr 记录：offsetNK 是下一条记录
			hr = hashRecord{offsetNK: binary.LittleEndian.Uint32(body[0:4]), hashData: nil}
		case "ri", "lh":
			cnt := int(binary.LittleEndian.Uint16(body[2:4]))
			for _, sub := range parseHashList(body[4:], cnt) {
				if res := h.findSubkeyRec(sub, keyName); res != nil {
					return res
				}
			}
			return nil
		case "nk":
			nk, err := parseNK(body)
			if err != nil {
				return nil
			}
			if strings.EqualFold(nk.Name, keyName) {
				return nk
			}
			return nil
		default:
			return nil
		}
	}
	return nil
}

// keyOffsets 按 lf/lh 的哈希规则返回可能匹配的子键 offset。
func keyOffsets(typ string, recs []hashRecord, keyName string) []uint32 {
	var out []uint32
	for _, hr := range recs {
		if typ == "lh" {
			if bytes.Equal(hr.hashData, lhHash(keyName)) {
				out = append(out, hr.offsetNK)
			}
		} else { // lf
			name4 := strings.ToLower(keyName)
			if len(name4) > 4 {
				name4 = name4[:4]
			}
			hashName := strings.TrimRight(string(hr.hashData), "\x00")
			if strings.EqualFold(hashName, name4) {
				out = append(out, hr.offsetNK)
			}
		}
	}
	return out
}

// lhHash 计算 lh 记录的 4 字节哈希（同 aiowinreg NTRegistryLH.calc_hash）。
func lhHash(keyName string) []byte {
	res := uint64(0)
	for i := 0; i < len(keyName); i++ {
		c := keyName[i]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		res *= 37
		res += uint64(c)
	}
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(res&0xffffffff))
	return out
}

// FindKey 按反斜杠分隔的路径查找键；空路径返回根键。
func (h *Hive) FindKey(keyPath string) (*NK, error) {
	if h.root == nil {
		return nil, errors.New("hive not set up")
	}
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return h.root, nil
	}
	parent := h.root
	for _, part := range strings.Split(keyPath, "\\") {
		child, err := h.findSubkey(parent, part)
		if err != nil {
			return nil, err
		}
		if child == nil {
			return nil, fmt.Errorf("could not find subkey: %s", keyPath)
		}
		parent = child
	}
	return parent, nil
}

// EnumKey 枚举 keyPath 下的全部直接子键名（保持文件顺序）。
func (h *Hive) EnumKey(keyPath string) ([]string, error) {
	key, err := h.FindKey(keyPath)
	if err != nil {
		return nil, err
	}
	var names []string
	if key.SubkeyCntStable == 0 {
		return names, nil
	}
	body, err := h.getCell(key.OffsetLFStable)
	if err != nil {
		return names, nil
	}
	if len(body) < 4 {
		return names, nil
	}
	typ := string(body[:2])
	switch typ {
	case "lf", "lh":
		cnt := int(binary.LittleEndian.Uint16(body[2:4]))
		for _, hr := range parseHashList(body[4:], cnt) {
			nk, err := h.getNK(hr.offsetNK)
			if err == nil {
				names = append(names, nk.Name)
			}
		}
	case "ri":
		cnt := int(binary.LittleEndian.Uint16(body[2:4]))
		for _, hr := range parseHashList(body[4:], cnt) {
			names = append(names, h.enumListRec(hr)...)
		}
	}
	return names, nil
}

// enumListRec 递归枚举子键名（对应 aiowinreg.__get_name）。
func (h *Hive) enumListRec(hr hashRecord) []string {
	var names []string
	for i := 0; i < 255; i++ {
		body, err := h.getCell(hr.offsetNK)
		if err != nil || len(body) < 2 {
			break
		}
		switch string(body[:2]) {
		case "hr":
			hr = hashRecord{offsetNK: binary.LittleEndian.Uint32(body[0:4])}
		case "ri", "lh", "lf":
			cnt := int(binary.LittleEndian.Uint16(body[2:4]))
			for _, sub := range parseHashList(body[4:], cnt) {
				names = append(names, h.enumListRec(sub)...)
			}
			return names
		case "nk":
			nk, err := parseNK(body)
			if err != nil {
				return names
			}
			names = append(names, nk.Name)
			return names
		default:
			return names
		}
	}
	return names
}

// valueList 读取键的值列表（aiowinreg 读 value_cnt+1 项，负偏移跳过）。
func (h *Hive) valueList(offset uint32, cnt int) ([]int32, error) {
	body, err := h.getCell(offset)
	if err != nil {
		return nil, err
	}
	var out []int32
	for i := 0; i < cnt && 4*i+4 <= len(body); i++ {
		out = append(out, int32(binary.LittleEndian.Uint32(body[4*i:4*i+4])))
	}
	return out, nil
}

// GetValue 读取键值，返回 (类型, 数据)。
//
// 与 aiowinreg get_value 一致：数据长度 <5 时内联在 offset 字段；
// 否则读取 offset 指向的 cell 数据体（跳过 4 字节 size 头）。
// 返回的数据对二进制直接返回原字节；字符串类调用方自行解码。
func (h *Hive) GetValue(key *NK, valueName string) (uint32, []byte, error) {
	if key.ValueCnt == 0 {
		return 0, nil, fmt.Errorf("value not found: %s", valueName)
	}
	offs, err := h.valueList(key.OffsetValueList, int(key.ValueCnt)+1)
	if err != nil {
		return 0, nil, err
	}
	for _, off := range offs {
		if off < 0 {
			continue
		}
		body, err := h.getCell(uint32(off))
		if err != nil || len(body) < 20 {
			continue
		}
		vk, err := parseVK(body)
		if err != nil {
			continue
		}
		if vk.Flag&1 == 0 {
			if valueName == "default" {
				data, err := h.loadValueData(vk)
				return vk.ValueType, data, err
			}
			continue
		}
		if vk.Name == valueName {
			data, err := h.loadValueData(vk)
			return vk.ValueType, data, err
		}
	}
	return 0, nil, fmt.Errorf("value not found: %s", valueName)
}

// loadValueData 读取 vk 的值数据。
func (h *Hive) loadValueData(vk *VK) ([]byte, error) {
	dl := vk.DataLength
	if dl < 0 {
		dl = 0x7fffffff & dl
	}
	switch {
	case dl == 0:
		return nil, nil
	case dl < 5:
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, vk.OffsetData)
		return out, nil
	default:
		pos := hiveStart + int(vk.OffsetData) + 4
		if pos+int(dl) > len(h.data) {
			return nil, errors.New("value data out of range")
		}
		return h.data[pos : pos+int(dl)], nil
	}
}

// GetClass 读取键的 class 属性字符串（utf-16-le）。
func (h *Hive) GetClass(key *NK) (string, error) {
	if key.OffsetClassname == 0 || key.ClassNameLength == 0 {
		return "", nil
	}
	pos := hiveStart + int(key.OffsetClassname) + 4
	if pos+int(key.ClassNameLength) > len(h.data) {
		return "", errors.New("classname out of range")
	}
	return decodeUTF16LE(h.data[pos : pos+int(key.ClassNameLength)]), nil
}

// decodeUTF16LE 解码 UTF-16LE 字节为字符串。
func decodeUTF16LE(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-len(b)%2]
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	var sb strings.Builder
	for _, r := range u {
		if r >= 0xd800 && r <= 0xdbff && len(u) > 1 {
			// 简化处理代理对（本模块用到的键值名/class 均为 BMP）
		}
		sb.WriteRune(rune(r))
	}
	return sb.String()
}
