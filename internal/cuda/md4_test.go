//go:build cuda

package cuda

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/md4"
)

// ntRef 用权威参考（x/crypto/md4 + 标准 UTF-16LE 编码）计算 NT 哈希。
func ntRef(pw string) []byte {
	h := md4.New()
	h.Write(utf16le(pw))
	return h.Sum(nil)
}

// TestRawMD4VerifyMD4 验证 MD4 内核：标准 MD4 测试向量。
//
// 注意：checkHashNative 直接传字节（不经 utf16Encoded 转换层），
// 因此这里验证的是裸 MD4 作用于 ASCII 字节。
// md4("") = 31d6cfe0d16ae931b73c59d7e0c089c0
// md4("abc") = a448017aaf21d8525fc10ae87aa6729d
// md4("message digest") = d9130a8164549fe818874806e1c7014b
func TestRawMD4VerifyMD4(t *testing.T) {
	if !compiled() {
		t.Skip("not built with CUDA")
	}
	vectors := []struct {
		pw   string
		hash string
	}{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
	}
	for _, v := range vectors {
		check, err := hex.DecodeString(v.hash)
		if err != nil {
			t.Fatal(err)
		}
		rc, err := checkHashNative(HashRawMD4, v.pw, nil, nil, check, nil, 0, 0)
		if err != nil {
			t.Fatalf("checkHashNative(%q): %v", v.pw, err)
		}
		if rc != 1 {
			t.Errorf("md4(%q) did not match", v.pw)
		}
	}
	// 反例
	rc, err := checkHashNative(HashRawMD4, "abc", nil, nil, []byte("0123456789abcdef"), nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rc == 1 {
		t.Errorf("negative case matched")
	}
}

// TestRawMD4VerifyNT 验证 NT 哈希（hashcat -m 1000）端到端：
// CheckHash 会按 utf16Encoded 把密码转 UTF-16LE 再下发，即 NT(pw) = md4(utf16le(pw))。
// nt("123456") = 32ed87bdb5fdc5e9cba88547376818d4
// nt("password") = 8846f7eaee8fb117ad06bdd830b7586c
func TestRawMD4VerifyNT(t *testing.T) {
	if !compiled() {
		t.Skip("not built with CUDA")
	}
	vectors := []struct {
		pw   string
		hash string
	}{
		{"123456", "32ed87bdb5fdc5e9cba88547376818d4"},
		{"password", "8846f7eaee8fb117ad06bdd830b7586c"},
	}
	for _, v := range vectors {
		check, err := hex.DecodeString(v.hash)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := CheckHash(HashTarget{Algo: HashRawMD4, Check: check}, v.pw)
		if err != nil {
			t.Fatalf("CheckHash(%q): %v", v.pw, err)
		}
		if !ok {
			t.Errorf("NT(%q) did not match on GPU host reference", v.pw)
		}
	}
}

// TestRawMD4VerifyBatchGPU 在真实 GPU 上批量校验 NT 哈希（无设备时跳过）。
func TestRawMD4VerifyBatchGPU(t *testing.T) {
	if !compiled() {
		t.Skip("not built with CUDA")
	}
	dev, err := DefaultDevice()
	if err != nil {
		t.Skip("no CUDA device: " + err.Error())
	}
	check, err := hex.DecodeString("32ed87bdb5fdc5e9cba88547376818d4")
	if err != nil {
		t.Fatal(err)
	}
	target := HashTarget{Algo: HashRawMD4, Check: check}
	// 在候选流中埋入命中项，验证批量校验能找到它。
	passwords := make([]string, 0, 30000)
	for i := 0; i < 29999; i++ {
		passwords = append(passwords, "warmup-"+string(rune('a'+i%26))+string(rune('a'+(i/26)%26)))
	}
	passwords = append(passwords, "123456")
	idx, err := VerifyHash(target, passwords, dev.Index)
	if err != nil {
		t.Fatalf("VerifyHash: %v", err)
	}
	if idx != len(passwords)-1 {
		t.Errorf("GPU batch hit index = %d, want %d", idx, len(passwords)-1)
	}
	// 未命中场景
	miss, err := VerifyHash(target, []string{"nothing", "matches"}, dev.Index)
	if err != nil {
		t.Fatalf("VerifyHash miss: %v", err)
	}
	if miss != -1 {
		t.Errorf("miss index = %d, want -1", miss)
	}
}

// TestNTMD4VerifyHost 验证 HashNTMD4 内核内 UTF-8→UTF-16LE→MD4：
// 密码以原始 UTF-8 下发（不经 Go 侧 utf16Encoded 转换），命中与参考一致。
// 覆盖 ASCII 快速路径（123456）与 UTF-8 慢速路径（中文、代理对）。
func TestNTMD4VerifyHost(t *testing.T) {
	if !compiled() {
		t.Skip("not built with CUDA")
	}
	passwords := []string{
		"123456",   // ASCII 快速路径
		"password", // ASCII 快速路径
		"密码",       // 中文（3 字节 UTF-8）
		"密碼密碼",     // 中文重复
		"a密码b",     // 混合 ASCII+中文
		"𝄞𝄞",       // 代理对（U+1D11E MUSICAL SYMBOL G CLEF）
		"密码𝄞x",     // 中文+代理对+ASCII
	}
	for _, pw := range passwords {
		check := ntRef(pw)
		ok, err := CheckHash(HashTarget{Algo: HashNTMD4, Check: check}, pw)
		if err != nil {
			t.Fatalf("CheckHash(HashNTMD4, %q): %v", pw, err)
		}
		if !ok {
			t.Errorf("HashNTMD4(%q) 与参考不一致", pw)
		}
		// 反例：换一个字节应不命中
		bad := append([]byte{}, check...)
		bad[0] ^= 0xff
		ok, err = CheckHash(HashTarget{Algo: HashNTMD4, Check: bad}, pw)
		if err != nil {
			t.Fatalf("CheckHash negative %q: %v", pw, err)
		}
		if ok {
			t.Errorf("HashNTMD4(%q) 反例误命中", pw)
		}
	}
}

// TestNTMD4VerifyBatchGPU 在真实 GPU 上批量校验 HashNTMD4（原始 UTF-8 下发，
// 内核内转码），候选流中混入 ASCII 与中文命中项。无设备时跳过。
func TestNTMD4VerifyBatchGPU(t *testing.T) {
	if !compiled() {
		t.Skip("not built with CUDA")
	}
	dev, err := DefaultDevice()
	if err != nil {
		t.Skip("no CUDA device: " + err.Error())
	}
	check, err := hex.DecodeString("32ed87bdb5fdc5e9cba88547376818d4")
	if err != nil {
		t.Fatal(err)
	}
	target := HashTarget{Algo: HashNTMD4, Check: check}
	passwords := make([]string, 0, 30000)
	for i := 0; i < 29999; i++ {
		passwords = append(passwords, "warmup-"+string(rune('a'+i%26))+string(rune('a'+(i/26)%26)))
	}
	passwords = append(passwords, "123456")
	idx, err := VerifyHash(target, passwords, dev.Index)
	if err != nil {
		t.Fatalf("VerifyHash: %v", err)
	}
	if idx != len(passwords)-1 {
		t.Errorf("GPU batch hit index = %d, want %d", idx, len(passwords)-1)
	}
	// 中文密码端到端：用参考算出的 Check 下发，验证内核 UTF-8 慢速路径。
	cn := "密码"
	cnCheck := ntRef(cn)
	cnTarget := HashTarget{Algo: HashNTMD4, Check: cnCheck}
	cnBatch := []string{"wrong", "nope", cn, "also-wrong"}
	idx, err = VerifyHash(cnTarget, cnBatch, dev.Index)
	if err != nil {
		t.Fatalf("VerifyHash(cn): %v", err)
	}
	if idx != 2 {
		t.Errorf("GPU batch cn hit index = %d, want 2", idx)
	}
	// 未命中场景
	miss, err := VerifyHash(target, []string{"nothing", "matches"}, dev.Index)
	if err != nil {
		t.Fatalf("VerifyHash miss: %v", err)
	}
	if miss != -1 {
		t.Errorf("miss index = %d, want -1", miss)
	}
}
