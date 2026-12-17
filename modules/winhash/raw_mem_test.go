// 物理内存镜像页表遍历的单元测试。
//
// 构造一块模拟物理内存：PML4/PDPTE/PDE/PTE 四级页表 + 数据页，
// 验证 VA→PA 转换、PA→VA 反查、ReadAt 与 SearchInModule。
package winhash

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildRawFixture 构造模拟物理内存镜像。
//
// 页表布局：
//
//	0x1000 PML4    0x2000 PDPTE  0x3000 PDE  0x4000 PTE
//	0x5000 KUSER_SHARED_DATA 数据页（含 SystemTime）
//	0x6000 模块代码页（含 MARKER 签名）
//
// 映射：KUSER_SHARED_DATA(0xFFFFF78000000000) → 0x5000
//
//	modVA(0x00007FF700001000) → 0x6000（低 12 位取 0x1000，
//	避免与 KUSER_SHARED_DATA 的低 39 位索引撞车）
func buildRawFixture(t *testing.T) []byte {
	t.Helper()
	const (
		pml4PA   = 0x1000
		pdpPA    = 0x2000
		pdePA    = 0x3000
		ptePA    = 0x4000
		kusPA    = 0x5000
		modPA    = 0x6000
		pdp2PA   = 0x7000 // 内核区专用空 PDPTE 页（无有效映射）
		pdpModPA = 0x8000 // 模块映射专用页表链（与 KUSER_SHARED_DATA 完全独立）
		pdeModPA = 0x9000
		pteModPA = 0xA000
	)
	img := make([]byte, 0x10000) // 64KB 镜像

	// 数据页：KUSER_SHARED_DATA 模拟（TickCountMultiplier 非零 + SystemTime）。
	kus := img[kusPA : kusPA+0x20]
	binary.LittleEndian.PutUint32(kus[4:8], 0x12345678)
	binary.LittleEndian.PutUint64(kus[0x18:0x20], 130000000000000000) // 2012 年附近

	// 模块页：MARKER 签名。
	copy(img[modPA:modPA+6], []byte("MARKER"))

	// 计算索引。
	const kusVA = 0xFFFFF78000000000
	idx := func(va uint64) (i4, i3, i2, i1 uint64) {
		return (va >> 39) & 0x1FF, (va >> 30) & 0x1FF, (va >> 21) & 0x1FF, (va >> 12) & 0x1FF
	}
	k4, k3, k2, k1 := idx(kusVA)
	const modVA = 0x00007FF700001000
	m4, m3, m2, m1 := idx(modVA)

	// PML4：内核区指向空的 PDPTE 页（仅用于通过候选筛选，不产生映射），
	// 然后单独覆盖 KUSER_SHARED_DATA 与模块的 entry。
	pml4 := img[pml4PA : pml4PA+0x1000]
	for i := 256; i < 512; i++ {
		binary.LittleEndian.PutUint64(pml4[i*8:], pdp2PA|0x67)
	}
	binary.LittleEndian.PutUint64(pml4[k4*8:], pdpPA|0x67)
	binary.LittleEndian.PutUint64(pml4[m4*8:], pdpModPA|0x67)

	// PDPTE：KUSER_SHARED_DATA 与模块各用独立的页表链。
	pdp := img[pdpPA : pdpPA+0x1000]
	binary.LittleEndian.PutUint64(pdp[k3*8:], pdePA|0x67)

	pdpMod := img[pdpModPA : pdpModPA+0x1000]
	binary.LittleEndian.PutUint64(pdpMod[m3*8:], pdeModPA|0x67)

	// PDE：指向 PTE 页（4KB 映射）。
	pde := img[pdePA : pdePA+0x1000]
	binary.LittleEndian.PutUint64(pde[k2*8:], ptePA|0x67)

	pdeMod := img[pdeModPA : pdeModPA+0x1000]
	binary.LittleEndian.PutUint64(pdeMod[m2*8:], pteModPA|0x67)

	// PTE：映射数据页。
	pte := img[ptePA : ptePA+0x1000]
	binary.LittleEndian.PutUint64(pte[k1*8:], kusPA|0x67)

	pteMod := img[pteModPA : pteModPA+0x1000]
	binary.LittleEndian.PutUint64(pteMod[m1*8:], modPA|0x67)

	return img
}

func TestRawMemOpen(t *testing.T) {
	img := buildRawFixture(t)
	rm, err := openRawMem(img)
	if err != nil {
		t.Fatalf("openRawMem 失败: %v", err)
	}
	if len(rm.pml4s) == 0 {
		t.Fatal("未找到 PML4 候选")
	}
}

func TestRawMemLookupVA(t *testing.T) {
	img := buildRawFixture(t)
	rm, err := openRawMem(img)
	if err != nil {
		t.Fatal(err)
	}
	pml4 := rm.pml4s[0]
	pa, ok := rm.lookupVA(pml4, 0xFFFFF78000000000)
	if !ok || pa != 0x5000 {
		t.Errorf("KUSER_SHARED_DATA VA→PA = %x, ok=%v, 期望 0x5000", pa, ok)
	}
	pa2, ok := rm.lookupVA(pml4, 0x00007FF700001000)
	if !ok || pa2 != 0x6000 {
		t.Errorf("模块 VA→PA = %x, ok=%v, 期望 0x6000", pa2, ok)
	}
}

func TestRawMemLookupPA(t *testing.T) {
	img := buildRawFixture(t)
	rm, err := openRawMem(img)
	if err != nil {
		t.Fatal(err)
	}
	pml4 := rm.pml4s[0]
	va, ok := rm.lookupPA(pml4, 0x6000)
	if !ok || va != 0x00007FF700001000 {
		t.Errorf("PA→VA = %x, ok=%v, 期望 0x7ff700001000", va, ok)
	}
}

func TestRawMemReadAt(t *testing.T) {
	img := buildRawFixture(t)
	rm, err := openRawMem(img)
	if err != nil {
		t.Fatal(err)
	}
	pml4 := rm.pml4s[0]
	rm.active = pml4

	// 读取模块页内数据（单页映射；MARKER 在页首）。
	data, ok := rm.ReadAt(0x00007FF700001000, 0x1000)
	if !ok {
		t.Fatal("ReadAt 失败")
	}
	if !bytes.HasPrefix(data, []byte("MARKER")) {
		t.Errorf("ReadAt 数据不以 MARKER 开头")
	}
}

func TestRawMemSearchInModule(t *testing.T) {
	img := buildRawFixture(t)
	rm, err := openRawMem(img)
	if err != nil {
		t.Fatal(err)
	}
	// 忽略模块名（物理镜像无模块表）。
	va, err := rm.SearchInModule("lsasrv.dll", []byte("MARKER"))
	if err != nil {
		t.Fatalf("SearchInModule 失败: %v", err)
	}
	if va != 0x00007FF700001000 {
		t.Errorf("签名 VA = %x, 期望 0x7ff700001000", va)
	}
	if rm.active == 0 {
		t.Error("未选定 active PML4")
	}
}

// TestRawMemSearchNotFound 验证未命中签名。
func TestRawMemSearchNotFound(t *testing.T) {
	img := buildRawFixture(t)
	rm, err := openRawMem(img)
	if err != nil {
		t.Fatal(err)
	}
	va, err := rm.SearchInModule("lsasrv.dll", []byte("NOT_FOUND_BYTES"))
	if err != nil || va != -1 {
		t.Errorf("未命中应返回 -1,nil，实际 %x,%v", va, err)
	}
}
