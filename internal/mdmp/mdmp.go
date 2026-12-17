// Package mdmp 实现 Windows minidump（MDMP）文件的解析。
//
// 提供：文件头与 stream 目录、ModuleList、SystemInfo、Memory64List，
// 以及基于虚拟地址（VA）的内存读取与模块内模式搜索。
// 行为对齐 pypykatz 依赖的 minidump 库。
package mdmp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// StreamType 是 minidump stream 的类型标识。
//
// 注意：Microsoft MINIDUMP_STREAM_TYPE 的编号并非直觉顺序，
// SystemInfo=7、ModuleList=4、Memory64List=9。
const (
	StreamTypeThreadList   = 3
	StreamTypeModuleList   = 4
	StreamTypeMemoryList   = 5
	StreamTypeException    = 6
	StreamTypeSystemInfo   = 7
	StreamTypeThreadExList = 8
	StreamTypeMemory64List = 9
	StreamTypeCommentA     = 10
	StreamTypeCommentW     = 11
	StreamTypeHandleData   = 12
	StreamTypeUnloadedMod  = 14
	StreamTypeMiscInfo     = 15
	StreamTypeMemoryInfo   = 16
	StreamTypeThreadInfo   = 17
)

// Segment 是一个连续的内存段（StartVA..EndVA 映射到文件 BaseRva 起）。
type Segment struct {
	StartVA uint64
	EndVA   uint64
	BaseRva uint64
}

// Module 是一个已加载模块。
type Module struct {
	Name      string
	Base      uint64
	Size      uint32
	Timestamp uint32
}

// Minidump 是解析后的 minidump。
type Minidump struct {
	data     []byte
	segments []Segment
	modules  []Module
	Arch     uint16
	BuildNum uint32
	OS       string
}

// Open 解析 minidump 字节。
func Open(data []byte) (*Minidump, error) {
	if len(data) < 32 || !bytes.Equal(data[:4], []byte("MDMP")) {
		return nil, errors.New("not a minidump (missing MDMP signature)")
	}
	m := &Minidump{data: data}

	// stream 目录
	numStreams := int(binary.LittleEndian.Uint32(data[8:12]))
	dirRVA := int(binary.LittleEndian.Uint32(data[12:16]))
	for i := 0; i < numStreams; i++ {
		off := dirRVA + i*12
		if off+12 > len(data) {
			break
		}
		typ := binary.LittleEndian.Uint32(data[off : off+4])
		size := binary.LittleEndian.Uint32(data[off+4 : off+8])
		rva := binary.LittleEndian.Uint32(data[off+8 : off+12])
		if err := m.parseStream(typ, rva, size); err != nil {
			continue
		}
	}
	if len(m.segments) == 0 {
		return nil, errors.New("no memory segments found")
	}
	return m, nil
}

// parseStream 按类型解析一个 stream。
func (m *Minidump) parseStream(typ uint32, rva, size uint32) error {
	off := int(rva)
	if off+int(size) > len(m.data) {
		return errors.New("stream out of range")
	}
	switch typ {
	case StreamTypeSystemInfo:
		if size < 28 {
			return errors.New("systeminfo too short")
		}
		m.Arch = binary.LittleEndian.Uint16(m.data[off : off+2])
		major := binary.LittleEndian.Uint32(m.data[off+8 : off+12])
		minor := binary.LittleEndian.Uint32(m.data[off+12 : off+16])
		m.BuildNum = binary.LittleEndian.Uint32(m.data[off+16 : off+20])
		m.OS = fmt.Sprintf("Windows %d.%d - build %d", major, minor, m.BuildNum)
	case StreamTypeModuleList:
		cnt := int(binary.LittleEndian.Uint32(m.data[off : off+4]))
		p := off + 4
		for i := 0; i < cnt && p+108 <= len(m.data); i++ {
			base := binary.LittleEndian.Uint64(m.data[p : p+8])
			imgSize := binary.LittleEndian.Uint32(m.data[p+8 : p+12])
			timestamp := binary.LittleEndian.Uint32(m.data[p+16 : p+20])
			nameRVA := binary.LittleEndian.Uint32(m.data[p+20 : p+24])
			name := m.readString(int(nameRVA))
			m.modules = append(m.modules, Module{
				Name:      strings.ToLower(name),
				Base:      base,
				Size:      imgSize,
				Timestamp: timestamp,
			})
			p += 108
		}
	case StreamTypeMemory64List:
		if size < 16 {
			return errors.New("memory64list too short")
		}
		cnt := int(binary.LittleEndian.Uint64(m.data[off : off+8]))
		baseRva := int(binary.LittleEndian.Uint64(m.data[off+8 : off+16]))
		p := off + 16
		for i := 0; i < cnt && p+16 <= len(m.data); i++ {
			start := binary.LittleEndian.Uint64(m.data[p : p+8])
			dataSize := binary.LittleEndian.Uint64(m.data[p+8 : p+16])
			// 文件内对应偏移
			m.segments = append(m.segments, Segment{
				StartVA: start,
				EndVA:   start + dataSize,
				BaseRva: uint64(baseRva),
			})
			baseRva += int(dataSize)
			p += 16
		}
	}
	return nil
}

// readString 读取 RVA 处的 MINIDUMP_STRING（4 字节长度 + UTF-16LE）。
func (m *Minidump) readString(rva int) string {
	if rva+4 > len(m.data) {
		return ""
	}
	n := int(binary.LittleEndian.Uint32(m.data[rva : rva+4]))
	if rva+4+n > len(m.data) {
		return ""
	}
	raw := m.data[rva+4 : rva+4+n]
	if len(raw)%2 != 0 {
		raw = raw[:len(raw)-len(raw)%2]
	}
	u := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		u = append(u, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	var sb strings.Builder
	for _, r := range u {
		sb.WriteRune(rune(r))
	}
	return sb.String()
}

// ArchAMD64 报告是否为 x64 架构。
func (m *Minidump) ArchAMD64() bool { return m.Arch == 0x9 }

// Modules 返回模块列表。
func (m *Minidump) Modules() []Module { return m.modules }

// BuildNumber 返回系统构建号。
func (m *Minidump) BuildNumber() uint32 { return m.BuildNum }

// OSString 返回操作系统描述。
func (m *Minidump) OSString() string { return m.OS }

// ModuleByName 按名称查找模块（不区分大小写）。
func (m *Minidump) ModuleByName(name string) *Module {
	want := strings.ToLower(name)
	for i := range m.modules {
		if strings.Contains(m.modules[i].Name, want) {
			return &m.modules[i]
		}
	}
	return nil
}

// ReadAt 读取虚拟地址 addr 处 len 字节（跨段不处理，返回 nil 表示越界）。
func (m *Minidump) ReadAt(addr uint64, length int) ([]byte, bool) {
	if length < 0 {
		return nil, false
	}
	n := uint64(length)
	for _, seg := range m.segments {
		if addr < seg.StartVA {
			continue
		}
		rel := addr - seg.StartVA
		if rel > seg.EndVA-seg.StartVA || n > seg.EndVA-addr {
			continue
		}
		fileOff := seg.BaseRva + rel
		if fileOff+n > uint64(len(m.data)) {
			continue
		}
		return m.data[fileOff : fileOff+n], true
	}
	return nil, false
}

// ReadUintAt 读取虚拟地址 addr 处的 8 字节小端无符号整数（跨段返回 0,false）。
func (m *Minidump) ReadUintAt(addr uint64) (uint64, bool) {
	data, ok := m.ReadAt(addr, 8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(data), true
}

// SearchInModule 在模块内存范围内搜索 pattern，返回第一个命中的 VA（-1 表示未找到）。
//
// 逐段读取：对每个与模块范围相交的内存段，直接在文件数据中定位并搜索，
// 因此模块可以跨越多个内存段（如代码段与数据段分离映射）。
func (m *Minidump) SearchInModule(name string, pattern []byte) (int64, error) {
	mod := m.ModuleByName(name)
	if mod == nil {
		return -1, fmt.Errorf("module %s not found", name)
	}
	if mod.Base == 0 {
		return -1, fmt.Errorf("module %s has invalid base address 0", name)
	}
	endVA := mod.Base + uint64(mod.Size)
	for _, seg := range m.segments {
		if seg.EndVA <= mod.Base || seg.StartVA >= endVA {
			continue // 段与模块无交集
		}
		lo := seg.StartVA
		if mod.Base > lo {
			lo = mod.Base
		}
		hi := seg.EndVA
		if endVA < hi {
			hi = endVA
		}
		fileOff := int(seg.BaseRva) + int(lo-seg.StartVA)
		if fileOff < 0 || fileOff+int(hi-lo) > len(m.data) {
			continue
		}
		if idx := bytes.Index(m.data[fileOff:fileOff+int(hi-lo)], pattern); idx >= 0 {
			return int64(lo) + int64(idx), nil
		}
	}
	return -1, nil
}
