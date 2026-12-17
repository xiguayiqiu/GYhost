// 取证提取中 NT 哈希字典破解的单元测试。
package winhash

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBuildCrackedSection 验证字典破解命中与去重。
//
// 用已知向量：密码 "123456" 的 NT 哈希为 32ed87bdb5fdc5e9cba88547376818d4。
func TestBuildCrackedSection(t *testing.T) {
	dict := filepath.Join(t.TempDir(), "dict.txt")
	if err := os.WriteFile(dict, []byte("password\n123456\nadmin\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 命中 + 未命中 + 空/全零（应跳过）+ 重复哈希（应去重）。
	targets := []ntCrackTarget{
		{user: "yiqiu", rid: 1001, nt: "32ed87bdb5fdc5e9cba88547376818d4"},
		{user: "yiqiu2", rid: 1002, nt: "32ed87bdb5fdc5e9cba88547376818d4"}, // 重复哈希
		{user: "admin", rid: 500, nt: "31d6cfe0d16ae931b73c59d7e0c089c0"},   // 空密码
		{user: "ghost", rid: 999, nt: "ffffffffffffffffffffffffffffffff"},   // 未命中
		{user: "zero", rid: 998, nt: "00000000000000000000000000000000"},    // 全零跳过
		{user: "bad", rid: 997, nt: "nothex"},                               // 非法跳过
	}
	var notices []string
	notify := func(level NoticeLevel, msg string) { notices = append(notices, msg) }

	got := buildCrackedSection(targets, dict, false, nil, notify, false)
	if !strings.Contains(got, "yiqiu:1001:123456") {
		t.Errorf("未命中 yiqiu:1001:123456，输出:\n%s", got)
	}
	if strings.Contains(got, "yiqiu2") {
		t.Errorf("重复哈希不应重复输出，输出:\n%s", got)
	}
	if strings.Contains(got, "Cracked passwords") == false {
		t.Errorf("缺少标题段，输出:\n%s", got)
	}
	if len(notices) == 0 {
		t.Error("缺少破解统计提示")
	}
}

// TestBuildCrackedSectionNoHit 验证无命中时的输出与提示。
func TestBuildCrackedSectionNoHit(t *testing.T) {
	dict := filepath.Join(t.TempDir(), "dict.txt")
	if err := os.WriteFile(dict, []byte("surelynotfound\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	targets := []ntCrackTarget{
		{user: "yiqiu", rid: 1001, nt: "32ed87bdb5fdc5e9cba88547376818d4"},
	}
	var notices []string
	notify := func(level NoticeLevel, msg string) { notices = append(notices, msg) }
	got := buildCrackedSection(targets, dict, false, nil, notify, false)
	if got != "" {
		t.Errorf("无命中应返回空串，实际:\n%s", got)
	}
	if len(notices) == 0 {
		t.Error("缺少未命中提示")
	}
}

// TestBuildCrackedSectionBadDict 验证字典不可读时的警告提示。
func TestBuildCrackedSectionBadDict(t *testing.T) {
	targets := []ntCrackTarget{{user: "yiqiu", rid: 1001, nt: "32ed87bdb5fdc5e9cba88547376818d4"}}
	var notices []string
	notify := func(level NoticeLevel, msg string) { notices = append(notices, msg) }
	got := buildCrackedSection(targets, filepath.Join(t.TempDir(), "missing.txt"), false, nil, notify, false)
	if got != "" {
		t.Errorf("字典缺失应返回空串，实际:\n%s", got)
	}
	if len(notices) == 0 {
		t.Error("缺少警告提示")
	}
}

// TestIndexDictLines 验证并行行索引：偏移/长度正确、空行跳过、
// CRLF 去掉 \r、超长行（>MaxPasswordLen）分离到 unfit。
func TestIndexDictLines(t *testing.T) {
	// 构造：首行 "abc\n"（0..4），空行 "\n"（4..5），CRLF "pw\r\n"（5..9），
	// "tail\n"（9..14），末尾加一个超长行。
	dict := []byte("abc\n\npw\r\ntail\n" + strings.Repeat("x", cudaMaxPW+2) + "\n")
	offs, lens, unfit := indexDictLines(dict)
	_ = cudaMaxPW
	if len(offs) != 3 {
		t.Fatalf("期望 3 个有效行（abc/pw/tail），实际 %d: offs=%v lens=%v", len(offs), offs, lens)
	}
	// abc：偏移 0，长度 3
	if offs[0] != 0 || lens[0] != 3 {
		t.Errorf("abc 行索引错误: offs=%d lens=%d", offs[0], lens[0])
	}
	// pw：CRLF 行，偏移 5，长度 2（去掉 \r）
	if offs[1] != 5 || lens[1] != 2 {
		t.Errorf("pw(CRLF) 行索引错误: offs=%d lens=%d", offs[1], lens[1])
	}
	// tail：偏移 9，长度 4
	if offs[2] != 9 || lens[2] != 4 {
		t.Errorf("tail 行索引错误: offs=%d lens=%d", offs[2], lens[2])
	}
	// 超长行应进入 unfit
	if len(unfit) != 1 || len(unfit[0]) != cudaMaxPW+2 {
		t.Errorf("超长行分离错误: unfit=%d 行", len(unfit))
	}

	// 逐行校验索引定位的明文与预期一致。
	want := []string{"abc", "pw", "tail"}
	for i, w := range want {
		got := string(dict[offs[i] : offs[i]+lens[i]])
		if got != w {
			t.Errorf("行 %d 明文错误: 期望 %q 实际 %q", i, w, got)
		}
	}
}

// TestIndexDictLinesCRLFOnlyLF 验证纯 \n 结尾字典（Unix）索引正确。
func TestIndexDictLinesUnix(t *testing.T) {
	dict := []byte("one\ntwo\nthree\n")
	offs, lens, unfit := indexDictLines(dict)
	if len(offs) != 3 || len(unfit) != 0 {
		t.Fatalf("期望 3 行，实际 offs=%d unfit=%d", len(offs), len(unfit))
	}
	for i, w := range []string{"one", "two", "three"} {
		if got := string(dict[offs[i] : offs[i]+lens[i]]); got != w {
			t.Errorf("行 %d: 期望 %q 实际 %q", i, w, got)
		}
	}
}

// TestIndexDictLinesEmpty 验证空字典与全空行字典。
func TestIndexDictLinesEmpty(t *testing.T) {
	if offs, lens, unfit := indexDictLines(nil); len(offs) != 0 || len(lens) != 0 || len(unfit) != 0 {
		t.Error("空字典应返回空索引")
	}
	dict := []byte("\n\n\n")
	offs, _, unfit := indexDictLines(dict)
	if len(offs) != 0 || len(unfit) != 0 {
		t.Errorf("全空行应返回空索引: offs=%d unfit=%d", len(offs), len(unfit))
	}
}

// cudaMaxPW 测试用常量：对应 cuda.MaxPasswordLen。
const cudaMaxPW = 255

// TestIndexDictStream 验证流式索引：行内容、偏移、超长行分离，
// 以及 read 实时计数。
func TestIndexDictStream(t *testing.T) {
	dict := []byte("abc\n\npw\r\ntail\n" + strings.Repeat("x", cudaMaxPW+2) + "\n")
	var st crackStats
	data, offs, lens, unfit := indexDictStream(bytes.NewReader(dict), &st)
	_ = cudaMaxPW
	if len(offs) != 3 {
		t.Fatalf("期望 3 个有效行（abc/pw/tail），实际 %d: offs=%v lens=%v", len(offs), offs, lens)
	}
	// 逐行校验索引定位的明文与预期一致。
	want := []string{"abc", "pw", "tail"}
	for i, w := range want {
		got := string(data[offs[i] : offs[i]+lens[i]])
		if got != w {
			t.Errorf("行 %d 明文错误: 期望 %q 实际 %q", i, w, got)
		}
	}
	// 超长行应进入 unfit
	if len(unfit) != 1 || len(unfit[0]) != cudaMaxPW+2 {
		t.Errorf("超长行分离错误: unfit=%d 行", len(unfit))
	}
	// read 应等于全部非空行数（3 有效 + 1 超长 = 4；空行不计）。
	if st.read.Load() != 4 {
		t.Errorf("read 计数错误: %d, 期望 4", st.read.Load())
	}
	// 索引定位的行应互不重叠且按字典顺序。
	for i := 1; i < len(offs); i++ {
		if offs[i] < offs[i-1]+lens[i-1] {
			t.Fatalf("索引重叠: 行 %d 与行 %d", i-1, i)
		}
	}
}

// TestIndexDictStreamNoStats 验证 st 为 nil 时不更新进度。
func TestIndexDictStreamNoStats(t *testing.T) {
	dict := []byte("one\ntwo\n")
	data, offs, _, unfit := indexDictStream(bytes.NewReader(dict), nil)
	if len(offs) != 2 || len(unfit) != 0 {
		t.Fatalf("期望 2 行，实际 offs=%d unfit=%d", len(offs), len(unfit))
	}
	if len(data) == 0 {
		t.Error("data 不应为空")
	}
}

// TestIndexDictStreamEmpty 验证空输入。
func TestIndexDictStreamEmpty(t *testing.T) {
	data, offs, _, unfit := indexDictStream(bytes.NewReader(nil), nil)
	if len(data) != 0 || len(offs) != 0 || len(unfit) != 0 {
		t.Error("空输入应返回空索引")
	}
}
