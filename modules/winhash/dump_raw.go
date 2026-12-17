// 进程虚拟内存 raw 镜像的解析（dumpLSASS --dump 生成的 "GYHOSTRAW" 格式）。
//
// 与物理内存镜像（raw_mem.go）不同：进程 raw 镜像已按虚拟地址段直接拼接，
// 无需页表遍历。布局：
//
//	v1：9 字节 magic "GYHOSTRAW" + u32 版本 + u32 段数 + u32 build +
//	    N × {u64 start, u64 size} 段表 + 各段数据连续拼接
//	v2：在 v1 基础上于段表之前插入模块表（修复：无模块表时签名搜索
//	    在全镜像乱命中，AVL 树遍历到垃圾节点产生乱码）：
//	    9 字节 magic + u32 版本(2) + u32 段数 + u32 build + u32 模块数 +
//	    M × {u64 base, u64 size, u32 nameLen, name UTF-8} 模块表 +
//	    N × {u64 start, u64 size} 段表 + 各段数据连续拼接
package winhash

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// rawProcDump 基于进程 raw 镜像的内存来源。
type rawProcDump struct {
	data     []byte
	segments []rawSeg
	modules  []rawModule
	build    uint32
}

// rawSeg 一段虚拟内存数据（DataOff 相对镜像文件起点）。
type rawSeg struct {
	start   uint64
	size    uint64
	dataOff uint64
}

// rawModule 一个已加载模块（v2 起保存，供签名搜索限定范围）。
type rawModule struct {
	base uint64
	size uint64
	name string
}

// rawDumpMagic GYHOSTRAW 进程镜像的 magic（9 字节）。
const rawDumpMagic = "GYHOSTRAW"

// rawDumpVersion 当前支持的 GYHOSTRAW 版本（v2 含模块表）。
const rawDumpVersion = 2

// openRawDump 解析 "GYHOSTRAW" 进程镜像（v1 无模块表、v2 含模块表）。
func openRawDump(data []byte) (*rawProcDump, error) {
	if len(data) < 21 || !bytes.Equal(data[:9], []byte(rawDumpMagic)) {
		return nil, errors.New("not a GYHOSTRAW process image")
	}
	version := binary.LittleEndian.Uint32(data[9:13])
	if version < 1 || version > rawDumpVersion {
		return nil, fmt.Errorf("unsupported GYHOSTRAW version %d", version)
	}
	n := binary.LittleEndian.Uint32(data[13:17])
	build := binary.LittleEndian.Uint32(data[17:21])
	off := 21
	r := &rawProcDump{data: data, build: build}

	// v2：先读模块表。
	if version >= 2 {
		if off+4 > len(data) {
			return nil, errors.New("GYHOSTRAW header truncated")
		}
		m := binary.LittleEndian.Uint32(data[off : off+4])
		off += 4
		r.modules = make([]rawModule, 0, m)
		for i := uint32(0); i < m; i++ {
			if off+20 > len(data) {
				return nil, errors.New("GYHOSTRAW module table truncated")
			}
			base := binary.LittleEndian.Uint64(data[off : off+8])
			size := binary.LittleEndian.Uint64(data[off+8 : off+16])
			nameLen := binary.LittleEndian.Uint32(data[off+16 : off+20])
			off += 20
			if uint64(off)+uint64(nameLen) > uint64(len(data)) {
				return nil, errors.New("GYHOSTRAW module name truncated")
			}
			name := string(data[off : off+int(nameLen)])
			off += int(nameLen)
			r.modules = append(r.modules, rawModule{base: base, size: size, name: name})
		}
	}

	r.segments = make([]rawSeg, 0, n)
	for i := uint32(0); i < n; i++ {
		if off+16 > len(data) {
			return nil, errors.New("GYHOSTRAW segment table truncated")
		}
		start := binary.LittleEndian.Uint64(data[off : off+8])
		size := binary.LittleEndian.Uint64(data[off+8 : off+16])
		r.segments = append(r.segments, rawSeg{start: start, size: size})
		off += 16
	}
	// 数据区从段表之后开始，逐段累计。
	cur := uint64(off)
	for i := range r.segments {
		r.segments[i].dataOff = cur
		if cur+r.segments[i].size > uint64(len(data)) {
			return nil, errors.New("GYHOSTRAW data truncated")
		}
		cur += r.segments[i].size
	}
	return r, nil
}

// ReadAt 读取虚拟地址 addr 处 length 字节（跨段不处理）。
//
// 注意：addr 可能来自镜像内的损坏指针（如 UnicodeString.Buffer 读到垃圾值），
// 直接用 addr+uint64(length) 比较会整数溢出绕过边界检查，导致切片越界 panic。
// 因此改为「先判 addr >= start，再算相对偏移」，全部用不溢出的减法/比较。
func (r *rawProcDump) ReadAt(addr uint64, length int) ([]byte, bool) {
	if length < 0 {
		return nil, false
	}
	n := uint64(length)
	for _, s := range r.segments {
		if addr < s.start {
			continue
		}
		rel := addr - s.start
		if rel > s.size || n > s.size-rel {
			continue
		}
		fileOff := s.dataOff + rel
		if fileOff+n > uint64(len(r.data)) {
			continue
		}
		return r.data[fileOff : fileOff+n], true
	}
	return nil, false
}

// ReadUintAt 读取 8 字节小端整数。
func (r *rawProcDump) ReadUintAt(addr uint64) (uint64, bool) {
	data, ok := r.ReadAt(addr, 8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(data), true
}

// SearchInModule 在指定模块（或全镜像）内搜索签名，反查回 VA。
//
// v2 起保存模块表：优先按 name 匹配模块范围搜索，避免全镜像乱命中
// （旧版无模块表时，短签名在 76MB 镜像里随机命中，AVL 树遍历到垃圾节点
// 产生乱码）。v1/无模块表时回退全镜像搜索（签名较长仍可靠）。
func (r *rawProcDump) SearchInModule(name string, pattern []byte) (int64, error) {
	if len(pattern) == 0 {
		return -1, errors.New("empty pattern")
	}
	// 有模块表时：限定到匹配模块的段范围搜索。
	if len(r.modules) > 0 {
		var mod *rawModule
		for i := range r.modules {
			if r.modules[i].name == name {
				mod = &r.modules[i]
				break
			}
		}
		if mod == nil {
			// 模块表里没有该名字：按名字后缀匹配（如 "kerberos.dll"）。
			for i := range r.modules {
				if strings.HasSuffix(r.modules[i].name, name) {
					mod = &r.modules[i]
					break
				}
			}
		}
		if mod != nil {
			va, found := r.searchRange(mod.base, mod.base+mod.size, pattern)
			if found {
				return va, nil
			}
			return -1, nil
		}
		// 无匹配模块：回退全镜像搜索。
	}
	// 逐段搜索：命中后把文件偏移映射回虚拟地址。
	for _, s := range r.segments {
		seg := r.data[s.dataOff : s.dataOff+s.size]
		idx := bytes.Index(seg, pattern)
		if idx >= 0 {
			return int64(s.start + uint64(idx)), nil
		}
	}
	return -1, nil
}

// searchRange 在 [startVA, endVA) 虚拟地址范围内搜索签名。
func (r *rawProcDump) searchRange(startVA, endVA uint64, pattern []byte) (int64, bool) {
	for _, s := range r.segments {
		if s.start >= endVA || s.start+s.size <= startVA {
			continue // 段与范围不重叠
		}
		seg := r.data[s.dataOff : s.dataOff+s.size]
		idx := bytes.Index(seg, pattern)
		if idx < 0 {
			continue
		}
		va := s.start + uint64(idx)
		if va >= startVA && va < endVA {
			return int64(va), true
		}
	}
	return -1, false
}

// BuildNumber 返回转储时记录的构建号（供 MSV 模板选择）。
func (r *rawProcDump) BuildNumber() uint32 { return r.build }

// ArchAMD64 进程镜像默认按 x64 处理（现代 Windows 的 LSASS 均为 64 位）。
func (r *rawProcDump) ArchAMD64() bool { return true }

// isRawDump 判断字节流是否为 GYHOSTRAW 进程镜像。
func isRawDump(data []byte) bool {
	return len(data) >= 9 && bytes.Equal(data[:9], []byte(rawDumpMagic))
}
