// 物理内存镜像（Windows x64）的 LSASS 凭证提取。
//
// 与 minidump/live 不同，物理内存镜像（VMware .vmem / qemu / dd raw）没有
// 模块表与段映射，需要自行完成虚拟地址（VA）→物理地址（PA）转换：
//  1. 扫描镜像定位 PML4 页表（启发式：内核半区 entry 密集有效）
//  2. 对任意 VA 做四级页表遍历得到 PA
//  3. 模块内搜索 = 全镜像搜签名 → 命中 PA 逐个 PML4 反查回 VA
//
// 对齐 Windows x64 的 4KB 页 / 2MB 大页 / 1GB 大页。
package winhash

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// kuserSharedDataVA 是 KUSER_SHARED_DATA 的固定虚拟地址，用于验证 PML4 候选。
const kuserSharedDataVA = 0xFFFFF78000000000

// rawMem 基于物理内存镜像的内存来源。
type rawMem struct {
	data   []byte
	size   uint64
	pml4s  []uint64 // 候选 PML4 页的物理地址
	active uint64   // 选定用于 VA 读取的 PML4（首次反查成功后固定）
}

// openRawMem 解析物理内存镜像并定位页表。
func openRawMem(data []byte) (*rawMem, error) {
	r := &rawMem{data: data, size: uint64(len(data))}
	if err := r.findPML4s(); err != nil {
		return nil, err
	}
	if len(r.pml4s) == 0 {
		return nil, errors.New("raw image: no PML4 candidates found")
	}
	return r, nil
}

// findPML4s 扫描镜像收集 PML4 候选页。
//
// Windows x64 的 PML4：内核半区（entry 256..511）几乎全部有效且指向镜像内
// 的低物理内存；据此逐页筛选，再用 KUSER_SHARED_DATA 验证。
func (r *rawMem) findPML4s() error {
	const pageSize = 0x1000
	const kernelStart = 256
	for pa := uint64(0); pa+pageSize <= r.size; pa += pageSize {
		page := r.data[pa : pa+pageSize]
		cnt := 0
		for i := kernelStart; i < 512; i++ {
			e := binary.LittleEndian.Uint64(page[i*8 : i*8+8])
			if e&1 == 0 {
				continue
			}
			if e&(1<<63) != 0 { // NX/保留位异常
				continue
			}
			if (e>>12)<<12 >= r.size {
				continue
			}
			cnt++
		}
		if cnt > 100 {
			r.pml4s = append(r.pml4s, pa)
		}
	}
	// 验证候选：能映射 KUSER_SHARED_DATA 的才保留。
	verified := r.pml4s[:0]
	for _, p := range r.pml4s {
		if r.verifyPML4(p) {
			verified = append(verified, p)
		}
	}
	r.pml4s = verified
	return nil
}

// verifyPML4 验证该 PML4 能映射 KUSER_SHARED_DATA。
//
// KUSER_SHARED_DATA 结构：0x04 TickCountMultiplier（非零）、
// 0x18 SystemTime（FILETIME，应大于 2000 年）。
func (r *rawMem) verifyPML4(pml4 uint64) bool {
	pa, ok := r.lookupVA(pml4, kuserSharedDataVA)
	if !ok || pa+0x20 > r.size {
		return false
	}
	page := r.data[pa : pa+0x20]
	mult := binary.LittleEndian.Uint32(page[4:8])
	if mult == 0 {
		return false
	}
	st := binary.LittleEndian.Uint64(page[0x18 : 0x18+8])
	return st > 126227808000000000 // 2000-01-01 的 FILETIME
}

// readEntry 读取页表项。
func (r *rawMem) readEntry(table, idx uint64) (uint64, bool) {
	off := table + idx*8
	if off+8 > r.size {
		return 0, false
	}
	return binary.LittleEndian.Uint64(r.data[off : off+8]), true
}

// lookupVA 用给定 PML4 把 VA 转换为 PA（对齐 x64 四级页表，支持大页）。
func (r *rawMem) lookupVA(pml4, va uint64) (uint64, bool) {
	idx4 := (va >> 39) & 0x1FF
	idx3 := (va >> 30) & 0x1FF
	idx2 := (va >> 21) & 0x1FF
	idx1 := (va >> 12) & 0x1FF

	e4, ok := r.readEntry(pml4, idx4)
	if !ok || e4&1 == 0 {
		return 0, false
	}
	pdp := (e4 >> 12) << 12
	e3, ok := r.readEntry(pdp, idx3)
	if !ok || e3&1 == 0 {
		return 0, false
	}
	if e3&(1<<7) != 0 { // 1GB 大页
		pa := (e3 >> 30) << 30
		if pa >= r.size {
			return 0, false
		}
		return pa + (va & 0x3FFFFFFF), true
	}
	pd := (e3 >> 12) << 12
	e2, ok := r.readEntry(pd, idx2)
	if !ok || e2&1 == 0 {
		return 0, false
	}
	if e2&(1<<7) != 0 { // 2MB 大页
		pa := (e2 >> 21) << 21
		if pa >= r.size {
			return 0, false
		}
		return pa + (va & 0x1FFFFF), true
	}
	pt := (e2 >> 12) << 12
	e1, ok := r.readEntry(pt, idx1)
	if !ok || e1&1 == 0 {
		return 0, false
	}
	pa := (e1 >> 12) << 12
	if pa >= r.size {
		return 0, false
	}
	return pa + (va & 0xFFF), true
}

// lookupPA 反查：在给定 PML4 的映射中找目标 PA 对应的 VA。
func (r *rawMem) lookupPA(pml4, target uint64) (uint64, bool) {
	for i4 := uint64(0); i4 < 512; i4++ {
		e4, ok := r.readEntry(pml4, i4)
		if !ok || e4&1 == 0 {
			continue
		}
		pdp := (e4 >> 12) << 12
		for i3 := uint64(0); i3 < 512; i3++ {
			e3, ok := r.readEntry(pdp, i3)
			if !ok || e3&1 == 0 {
				continue
			}
			if e3&(1<<7) != 0 { // 1GB 大页
				pa := (e3 >> 30) << 30
				if target >= pa && target < pa+(1<<30) {
					return i4<<39 | i3<<30 | (target - pa), true
				}
				continue
			}
			pd := (e3 >> 12) << 12
			for i2 := uint64(0); i2 < 512; i2++ {
				e2, ok := r.readEntry(pd, i2)
				if !ok || e2&1 == 0 {
					continue
				}
				if e2&(1<<7) != 0 { // 2MB 大页
					pa := (e2 >> 21) << 21
					if target >= pa && target < pa+(1<<21) {
						return i4<<39 | i3<<30 | i2<<21 | (target - pa), true
					}
					continue
				}
				pt := (e2 >> 12) << 12
				for i1 := uint64(0); i1 < 512; i1++ {
					e1, ok := r.readEntry(pt, i1)
					if !ok || e1&1 == 0 {
						continue
					}
					pa := (e1 >> 12) << 12
					if target >= pa && target < pa+0x1000 {
						return i4<<39 | i3<<30 | i2<<21 | i1<<12 | (target - pa), true
					}
				}
			}
		}
	}
	return 0, false
}

// ReadAt 用选定的 PML4 读取 VA 处 length 字节（逐页）。
func (r *rawMem) ReadAt(addr uint64, length int) ([]byte, bool) {
	if r.active == 0 || length <= 0 {
		return nil, false
	}
	buf := make([]byte, length)
	off := 0
	cur := addr
	for off < length {
		pa, ok := r.lookupVA(r.active, cur)
		if !ok || pa >= r.size {
			return nil, false
		}
		pageLeft := 0x1000 - int(pa%0x1000)
		chunk := pageLeft
		if chunk > length-off {
			chunk = length - off
		}
		if pa+uint64(chunk) > r.size {
			return nil, false
		}
		copy(buf[off:off+chunk], r.data[pa:pa+uint64(chunk)])
		cur += uint64(chunk)
		off += chunk
	}
	return buf, true
}

// ReadUintAt 读取 8 字节小端整数。
func (r *rawMem) ReadUintAt(addr uint64) (uint64, bool) {
	data, ok := r.ReadAt(addr, 8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(data), true
}

// SearchInModule 全镜像搜索签名，反查回 VA。
//
// name 参数忽略（物理镜像无模块表）；签名是 100+ 位随机序列，全镜像命中
// 基本就是真实模块代码页，反查成功的 PML4 即包含该映射的进程页表。
func (r *rawMem) SearchInModule(name string, pattern []byte) (int64, error) {
	hits := findAllBytes(r.data, pattern)
	if len(hits) == 0 {
		return -1, nil
	}
	// 先用已选定的 PML4 反查（后续包都基于同一进程）。
	if r.active != 0 {
		for _, pa := range hits {
			if va, ok := r.lookupPA(r.active, pa); ok {
				return int64(va), nil
			}
		}
	}
	// 逐个候选 PML4 反查，选定能映射的首个。
	for _, pa := range hits {
		for _, pml4 := range r.pml4s {
			if va, ok := r.lookupPA(pml4, pa); ok {
				r.active = pml4
				return int64(va), nil
			}
		}
	}
	return -1, nil
}

// findAllBytes 返回 pattern 在 data 中所有出现的偏移。
func findAllBytes(data, pattern []byte) []uint64 {
	if len(pattern) == 0 {
		return nil
	}
	var hits []uint64
	idx := 0
	for {
		i := bytes.Index(data[idx:], pattern)
		if i < 0 {
			break
		}
		hits = append(hits, uint64(idx+i))
		idx += i + 1
	}
	return hits
}

// BuildNumber 物理镜像无法直接得知构建号（返回 0，模板按暴力尝试）。
func (r *rawMem) BuildNumber() uint32 { return 0 }

// ArchAMD64 物理内存镜像按 x64 处理。
func (r *rawMem) ArchAMD64() bool { return true }

// String 便于调试。
func (r *rawMem) String() string {
	return fmt.Sprintf("rawMem(pml4 candidates=%d, size=0x%x)", len(r.pml4s), r.size)
}
