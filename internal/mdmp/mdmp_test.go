// Package mdmp 的解析与内存搜索单元测试。
package mdmp

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildDump 构造一个最小 minidump：包含 SystemInfo、ModuleList、Memory64List
// 三个 stream。内存区域含两个段（模拟模块跨段），其中段 A 带标记字节。
// 所有 RVA 均为相对文件起始的偏移。
func buildDump(t *testing.T, moduleName string, base uint64, size uint32) *Minidump {
	t.Helper()

	// 段内容：段 A（0x1000..0x2000）与段 B（0x2000..0x3000）。
	segA := bytes.Repeat([]byte{0xAA}, 0x1000)
	segB := bytes.Repeat([]byte{0xBB}, 0x1000)
	marker := []byte("MARKER")
	copy(segA[0x500:], marker)

	sysInfo := make([]byte, 28)
	binary.LittleEndian.PutUint16(sysInfo[0:2], 9) // PROCESSOR_ARCHITECTURE_AMD64
	binary.LittleEndian.PutUint32(sysInfo[16:20], 19045)

	mod := make([]byte, 108)
	binary.LittleEndian.PutUint64(mod[0:8], base)
	binary.LittleEndian.PutUint32(mod[8:12], size)
	modList := make([]byte, 4+108)
	binary.LittleEndian.PutUint32(modList[0:4], 1)
	copy(modList[4:112], mod)

	// 组装文件内容（RVA 随写入位置累积）。
	var file bytes.Buffer
	hdrOff := file.Len()
	hdr := make([]byte, 32)
	dirOff := hdrOff + 32
	dir := make([]byte, 3*12) // 3 个 stream 目录项
	file.Write(hdr)
	file.Write(dir)

	sysOff := file.Len()
	file.Write(sysInfo)
	modOff := file.Len()
	file.Write(modList)
	memOff := file.Len()
	file.Write(make([]byte, 16+2*16)) // Memory64List 描述符
	memDataOff := file.Len()
	file.Write(segA)
	file.Write(segB)
	nameOff := file.Len()
	name := []byte(moduleName)
	nameBlob := make([]byte, 4+len(name)*2)
	binary.LittleEndian.PutUint32(nameBlob[0:4], uint32(len(name)*2))
	for i, b := range name {
		binary.LittleEndian.PutUint16(nameBlob[4+i*2:], uint16(b))
	}
	file.Write(nameBlob)

	data := file.Bytes()
	// 回填头。
	binary.LittleEndian.PutUint32(data[hdrOff+4:], uint32(len(data))) // 校验和等可忽略
	copy(data[hdrOff:hdrOff+4], []byte("MDMP"))
	binary.LittleEndian.PutUint32(data[hdrOff+8:hdrOff+12], 3)
	binary.LittleEndian.PutUint32(data[hdrOff+12:hdrOff+16], uint32(dirOff))
	// 目录项：{type, size, rva}。
	entries := [][3]uint32{
		{StreamTypeSystemInfo, uint32(len(sysInfo)), uint32(sysOff)},
		{StreamTypeModuleList, uint32(len(modList)), uint32(modOff)},
		{StreamTypeMemory64List, uint32(16 + 2*16), uint32(memOff)},
	}
	for i, e := range entries {
		p := dirOff + i*12
		binary.LittleEndian.PutUint32(data[p:p+4], e[0])
		binary.LittleEndian.PutUint32(data[p+4:p+8], e[1])
		binary.LittleEndian.PutUint32(data[p+8:p+12], e[2])
	}
	// 回填模块名 RVA。
	binary.LittleEndian.PutUint32(data[modOff+4+20:modOff+4+24], uint32(nameOff))
	// 回填 Memory64List：2 段，BaseRva=memDataOff。
	binary.LittleEndian.PutUint64(data[memOff:memOff+8], 2)
	binary.LittleEndian.PutUint64(data[memOff+8:memOff+16], uint64(memDataOff))
	segs := [][2]uint64{{0x1000, 0x1000}, {0x2000, 0x1000}} // {StartVA, Size}
	for i, s := range segs {
		p := memOff + 16 + i*16
		binary.LittleEndian.PutUint64(data[p:p+8], s[0])
		binary.LittleEndian.PutUint64(data[p+8:p+16], s[1])
	}

	m, err := Open(data)
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	return m
}

func TestOpenMetadata(t *testing.T) {
	m := buildDump(t, "lsasrv.dll", 0x140000000, 0x10000)
	if !m.ArchAMD64() {
		t.Error("ArchAMD64 应为 true")
	}
	if m.BuildNumber() != 19045 {
		t.Errorf("BuildNumber = %d, 期望 19045", m.BuildNumber())
	}
	mod := m.ModuleByName("lsasrv")
	if mod == nil {
		t.Fatal("未找到模块 lsasrv.dll")
	}
	if mod.Base != 0x140000000 || mod.Size != 0x10000 {
		t.Errorf("模块 = base %#x size %d", mod.Base, mod.Size)
	}
}

// TestSearchInModuleCrossSegment 验证模块跨段时的搜索：标记字节在段 A
// （VA 0x1500），模块范围 0x1000..0x3000 覆盖段 A 与段 B。
func TestSearchInModuleCrossSegment(t *testing.T) {
	m := buildDump(t, "lsasrv.dll", 0x1000, 0x2000)
	hit, err := m.SearchInModule("lsasrv.dll", []byte("MARKER"))
	if err != nil {
		t.Fatalf("SearchInModule 失败: %v", err)
	}
	want := int64(0x1500)
	if hit != want {
		t.Errorf("命中 VA = %#x, 期望 %#x", hit, want)
	}
}

// TestSearchInModuleNotInRange 验证模块范围外的字节不会被命中：标记在
// 0x1500（段 A 内），但模块 base 高于段 A。
func TestSearchInModuleNotInRange(t *testing.T) {
	m := buildDump(t, "lsasrv.dll", 0x1800, 0x800)
	hit, err := m.SearchInModule("lsasrv.dll", []byte("MARKER"))
	if err != nil {
		t.Fatalf("SearchInModule 失败: %v", err)
	}
	if hit != -1 {
		t.Errorf("模块范围外应未命中, 实际 %#x", hit)
	}
}

func TestSearchInModuleNotFound(t *testing.T) {
	m := buildDump(t, "ntdll.dll", 0x180000000, 0x1000)
	if _, err := m.SearchInModule("no_such_module", []byte("x")); err == nil {
		t.Error("缺失模块应返回错误")
	}
	hit, err := m.SearchInModule("ntdll.dll", []byte("NOT_PRESENT"))
	if err != nil {
		t.Fatalf("SearchInModule 失败: %v", err)
	}
	if hit != -1 {
		t.Errorf("未命中模式应返回 -1, 实际 %#x", hit)
	}
}

// TestSearchInModuleZeroBase 验证 base=0 的模块被拒绝。
func TestSearchInModuleZeroBase(t *testing.T) {
	m := buildDump(t, "bad.dll", 0, 0x1000)
	if _, err := m.SearchInModule("bad.dll", []byte("MARKER")); err == nil {
		t.Error("base=0 的模块应返回错误")
	}
}
