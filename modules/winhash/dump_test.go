// dump 功能（--dump 转储）的单元测试。
package winhash

import (
	"bytes"
	"encoding/binary"
	"testing"

	"gyhost/internal/mdmp"
)

// testLe16 / testLe32 / testLe64 测试用小端编码（le32/le64 在 Windows
// 专属文件里定义，此处独立实现保证 Linux 上也能跑测试）。
func testLe16(v uint16) []byte { b := make([]byte, 2); binary.LittleEndian.PutUint16(b, v); return b }
func testLe32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }
func testLe64(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }

// littleEndianUint64 把字节串解释为小端 uint64（不足 8 字节高位补 0）。
func littleEndianUint64(b []byte) uint64 {
	var v uint64
	for i := 0; i < len(b) && i < 8; i++ {
		v |= uint64(b[i]) << (8 * i)
	}
	return v
}

// TestRawDumpRoundTrip 验证 GYHOSTRAW 进程镜像的写/读往返：
// 构造段表 + 数据，openRawDump 能正确重建虚拟地址映射并搜索。
func TestRawDumpRoundTrip(t *testing.T) {
	// 手工构造：magic + version + 段数 + build + 段表 + 数据。
	seg1 := []byte("AAAAAA")
	seg2 := []byte("password123")
	data := []byte(rawDumpMagic)
	data = append(data, testLe32(1)...)                 // version
	data = append(data, testLe32(2)...)                 // 段数
	data = append(data, testLe32(19045)...)             // build
	data = append(data, testLe64(0x1000)...)            // seg1 start
	data = append(data, testLe64(uint64(len(seg1)))...) // seg1 size
	data = append(data, testLe64(0x2000)...)            // seg2 start
	data = append(data, testLe64(uint64(len(seg2)))...) // seg2 size
	data = append(data, seg1...)
	data = append(data, seg2...)

	r, err := openRawDump(data)
	if err != nil {
		t.Fatalf("openRawDump: %v", err)
	}
	if r.BuildNumber() != 19045 {
		t.Errorf("BuildNumber = %d, want 19045", r.BuildNumber())
	}
	// ReadAt 跨段读取
	if got, ok := r.ReadAt(0x1002, 2); !ok || string(got) != "AA" {
		t.Errorf("ReadAt(0x1002,2) = %q,%v", got, ok)
	}
	if got, ok := r.ReadAt(0x2000, len(seg2)); !ok || string(got) != string(seg2) {
		t.Errorf("ReadAt(0x2000) = %q,%v", got, ok)
	}
	// ReadUintAt：0x2000 处 8 字节 = "password" 的小端（seg2 前 8 字节）
	if v, ok := r.ReadUintAt(0x2000); !ok || v != littleEndianUint64([]byte("password")) {
		t.Errorf("ReadUintAt(0x2000) = %d,%v", v, ok)
	}
	// 越界
	if _, ok := r.ReadAt(0x3000, 1); ok {
		t.Error("越界地址不应读取成功")
	}
	// SearchInModule：全镜像搜索命中后映射回 VA
	va, err := r.SearchInModule("lsasrv.dll", []byte("word"))
	if err != nil {
		t.Fatalf("SearchInModule: %v", err)
	}
	// "password123" 中 "word" 起始于偏移 4（p-a-s-s-w-o-r-d）
	if va != int64(0x2004) {
		t.Errorf("SearchInModule VA = %#x, want 0x2004", va)
	}
	// 未命中
	va, err = r.SearchInModule("lsasrv.dll", []byte("zzzz"))
	if err != nil || va != -1 {
		t.Errorf("未命中应返回 -1, got %#x, %v", va, err)
	}
	// isRawDump 识别
	if !isRawDump(data) {
		t.Error("isRawDump 应识别 GYHOSTRAW")
	}
}

// TestRawDumpRejectsBad 验证非法镜像被拒绝。
func TestRawDumpRejectsBad(t *testing.T) {
	if _, err := openRawDump([]byte("XXXX")); err == nil {
		t.Error("非法 magic 应报错")
	}
	if isRawDump([]byte("GYHOSTXXX")) {
		t.Error("错误 magic 不应被识别")
	}
}

// TestRawDumpV2ModuleSearch 验证 v2 格式（带模块表）能解析模块表，
// 且 SearchInModule 限定到模块范围搜索（避免全镜像乱命中）。
func TestRawDumpV2ModuleSearch(t *testing.T) {
	// 构造 v2：magic + version=2 + 段数 + build + 模块数 + 模块表 + 段表 + 数据。
	seg := []byte("AAAAxxlsasrv.dll-code")
	modBase, modSize := uint64(0x1000), uint64(0x2000)
	var b bytes.Buffer
	b.WriteString(rawDumpMagic)
	b.Write(testLe32(2))                // version
	b.Write(testLe32(1))                // 段数
	b.Write(testLe32(19045))            // build
	b.Write(testLe32(1))                // 模块数
	b.Write(testLe64(modBase))          // 模块 base
	b.Write(testLe64(modSize))          // 模块 size
	b.Write(testLe32(10))               // nameLen（"lsasrv.dll" 为 10 字节）
	b.WriteString("lsasrv.dll")         // name（10 字节）
	b.Write(testLe64(0x1000))           // 段 start
	b.Write(testLe64(uint64(len(seg)))) // 段 size
	b.Write(seg)

	r, err := openRawDump(b.Bytes())
	if err != nil {
		t.Fatalf("openRawDump(v2): %v", err)
	}
	if len(r.modules) != 1 || r.modules[0].name != "lsasrv.dll" || r.modules[0].base != modBase {
		t.Errorf("模块表解析错误: %+v", r.modules)
	}
	// SearchInModule 限定模块范围：签名在模块段内命中。
	va, err := r.SearchInModule("lsasrv.dll", []byte("xx"))
	if err != nil {
		t.Fatalf("SearchInModule: %v", err)
	}
	if va != 0x1000+4 { // "xx" 在 seg 偏移 4
		t.Errorf("SearchInModule VA = %#x, want 0x1004", va)
	}
	// 模块范围内未命中 → -1（不越过模块边界全镜像搜索）。
	va, err = r.SearchInModule("lsasrv.dll", []byte("yy"))
	if err != nil || va != -1 {
		t.Errorf("模块范围未命中应返回 -1, got %#x, %v", va, err)
	}
}

// TestMinidumpWriterLayout 验证 writeMinidump 生成的 MDMP 布局可被
// mdmp.Open 解析回（模块表、内存段、arch/build 一致）。
//
// 该测试不依赖 Windows：直接用构造的内存段调用 writeMinidump 的布局逻辑，
// 但 writeMinidump 依赖 liveProc（Windows），因此这里构造一个轻量替代：
// 直接把已知 MDMP 字节交给 mdmp.Open 验证解析器兼容性。
func TestMinidumpWriterLayout(t *testing.T) {
	// 手工构造与 writeMinidump 相同的最小 MDMP：
	// 头部 + 目录(3 stream) + SystemInfo + ModuleList + Memory64List + 数据。
	seg := []byte("123456")
	modName := "lsasrv.dll"

	var b bytes.Buffer
	b.WriteString("MDMP")
	b.Write(testLe32(0xa793))
	b.Write(testLe32(3))  // stream count
	b.Write(testLe32(32)) // directory rva
	b.Write(testLe32(0))  // checksum
	b.Write(testLe32(0))  // timestamp
	b.Write(testLe64(0))  // flags

	dirRva := 32
	sysRva := dirRva + 3*12
	modRva := sysRva + 48
	namesBase := modRva + 4 + 108
	memListRva := namesBase + 4 + len(modName)*2 + 2 // 长度字段 + UTF16 + NUL
	memDataRva := memListRva + 16 + 16

	// 目录
	b.Write(testLe32(mdmp.StreamTypeSystemInfo))
	b.Write(testLe32(48))
	b.Write(testLe32(uint32(sysRva)))
	b.Write(testLe32(mdmp.StreamTypeModuleList))
	b.Write(testLe32(4 + 108))
	b.Write(testLe32(uint32(modRva)))
	b.Write(testLe32(mdmp.StreamTypeMemory64List))
	b.Write(testLe32(16 + 16))
	b.Write(testLe32(uint32(memListRva)))

	// SystemInfo
	b.Write(testLe16(0x9)) // arch AMD64
	b.Write(testLe16(0))
	b.Write(testLe16(0))
	b.Write([]byte{1, 1})
	b.Write(testLe32(10))
	b.Write(testLe32(0))
	b.Write(testLe32(19045))
	b.Write(testLe32(2))
	b.Write(testLe32(0))
	b.Write(testLe16(0))      // reserved[0]
	b.Write(testLe16(0))      // reserved[1]
	b.Write(testLe16(0))      // reserved[2]
	b.Write(make([]byte, 14)) // 补足到 48 字节（union 保留区）

	// ModuleList
	b.Write(testLe32(1))                 // 1 module
	b.Write(testLe64(0x140000000))       // base
	b.Write(testLe32(0x200000))          // size
	b.Write(testLe32(0))                 // checksum
	b.Write(testLe32(0))                 // timestamp
	b.Write(testLe32(uint32(namesBase))) // name rva
	b.Write(make([]byte, 52))            // VS_FIXEDFILEINFO
	b.Write(make([]byte, 8))
	b.Write(make([]byte, 8))
	b.Write(make([]byte, 8))
	b.Write(make([]byte, 8))
	// 模块名 MINIDUMP_STRING
	b.Write(testLe32(uint32(len(modName) * 2))) // 长度不含 NUL
	b.Write(utf16LE(modName))
	b.Write([]byte{0, 0})

	// Memory64List
	b.Write(testLe64(1)) // 1 range
	b.Write(testLe64(uint64(memDataRva)))
	b.Write(testLe64(0x1000)) // start VA
	b.Write(testLe64(uint64(len(seg))))

	// 数据
	b.Write(seg)

	m, err := mdmp.Open(b.Bytes())
	if err != nil {
		t.Fatalf("mdmp.Open 解析生成的 MDMP 失败: %v", err)
	}
	if !m.ArchAMD64() {
		t.Error("arch 应为 AMD64")
	}
	if m.BuildNumber() != 19045 {
		t.Errorf("build = %d, want 19045", m.BuildNumber())
	}
	mods := m.Modules()
	if len(mods) != 1 || mods[0].Name != modName {
		t.Errorf("module 解析错误: %+v", mods)
	}
	if got, ok := m.ReadAt(0x1000, len(seg)); !ok || string(got) != string(seg) {
		t.Errorf("内存段读取失败: %q,%v", got, ok)
	}
}
