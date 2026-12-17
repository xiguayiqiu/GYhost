package winhash

import (
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
)

// 参考实现：pypykatz/pypykatz/utils/crypto/winhash.py（unicrypto 运行时）。
// 下面所有期望值均由参考实现逐字节生成，见测试注释对应的输入。

func TestNT(t *testing.T) {
	cases := []struct {
		password string
		want     string
	}{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"password", "8846f7eaee8fb117ad06bdd830b7586c"},
		{"123456", "32ed87bdb5fdc5e9cba88547376818d4"},
		{"Test1234", "b9e0cfceaf6d077970306a2fd88a7c0a"},
		{"admin", "209c6174da490caeb422f3fa5a7ae634"},
		{"test", "0cb6948805f797bf2a82807973b89537"},
	}
	for _, c := range cases {
		t.Run(c.password, func(t *testing.T) {
			h, err := NT(c.password)
			if err != nil {
				t.Fatalf("NT(%q) 报错: %v", c.password, err)
			}
			if got := hex.EncodeToString(h); got != c.want {
				t.Errorf("NT(%q) = %s，期望 %s", c.password, got, c.want)
			}
		})
	}
}

func TestLM(t *testing.T) {
	cases := []struct {
		password string
		want     string
	}{
		{"", "aad3b435b51404eeaad3b435b51404ee"},
		{"password", "e52cac67419a9a224a3b108f3fa6cb6d"},
		// LM 先转大写，因此 PASSWORD 与 password 结果相同
		{"PASSWORD", "e52cac67419a9a224a3b108f3fa6cb6d"},
		{"123456", "44efce164ab921caaad3b435b51404ee"},
		{"Test1234", "624aac413795cdc1ff17365faf1ffe89"},
		{"admin", "f0d412bd764ffe81aad3b435b51404ee"},
	}
	for _, c := range cases {
		t.Run(c.password, func(t *testing.T) {
			h, err := LM(c.password)
			if err != nil {
				t.Fatalf("LM(%q) 报错: %v", c.password, err)
			}
			if got := hex.EncodeToString(h); got != c.want {
				t.Errorf("LM(%q) = %s，期望 %s", c.password, got, c.want)
			}
		})
	}
}

// TestLMNonASCII 确认 LM 对非 ASCII 密码明确报错（与参考实现的
// .encode('ascii') 抛异常行为对齐），且不影响其它类型。
func TestLMNonASCII(t *testing.T) {
	_, err := LM("密码")
	if err == nil {
		t.Error("LM(非 ASCII 密码) 应报错")
	}
	if !errors.Is(err, errNotASCII) {
		t.Errorf("LM 错误应为 errNotASCII，实际 %v", err)
	}
	// NT 支持任意 Unicode，不应受影响
	h, err := NT("密码")
	if err != nil {
		t.Fatalf("NT(非 ASCII 密码) 报错: %v", err)
	}
	if len(h) != 16 {
		t.Errorf("NT(非 ASCII 密码) 长度 = %d，期望 16", len(h))
	}
}

func TestNTLMV2Key(t *testing.T) {
	cases := []struct {
		username string
		domain   string
		password string
		want     string
	}{
		{"Administrator", "WORKDOM", "password", "2f53fb100d9d4d55ddd5c67aec7a5b8f"},
		{"alice", "CORP", "Test1234", "93e45feab15d257bc3b8e6d79ab65001"},
		{"tester", "DOM", "test", "d4d1dd3151b13cb8dda09efdc7254baf"},
	}
	for _, c := range cases {
		t.Run(c.username+"/"+c.domain, func(t *testing.T) {
			h, err := NTLMV2Key(c.username, c.domain, c.password)
			if err != nil {
				t.Fatalf("NTLMV2Key 报错: %v", err)
			}
			if got := hex.EncodeToString(h); got != c.want {
				t.Errorf("NTLMV2Key(%s,%s,%s) = %s，期望 %s",
					c.username, c.domain, c.password, got, c.want)
			}
		})
	}
}

func TestDCC1(t *testing.T) {
	cases := []struct {
		username string
		password string
		want     string
	}{
		{"admin", "password", "91a9aa4193a9d37df6a63ab0f8c38bbd"},
		{"tester", "test", "6d660f010e9f0c1d8fea6b4b268e6360"},
		{"Administrator", "123456", "d540cf3102919879547d454459c1e5f9"},
		{"alice", "Test1234", "9fb37cfdd0a73f4b4595af2683e43041"},
	}
	for _, c := range cases {
		t.Run(c.username, func(t *testing.T) {
			h, err := DCC1(c.username, c.password)
			if err != nil {
				t.Fatalf("DCC1 报错: %v", err)
			}
			if got := hex.EncodeToString(h); got != c.want {
				t.Errorf("DCC1(%s,%s) = %s，期望 %s", c.username, c.password, got, c.want)
			}
		})
	}
}

func TestDCC2(t *testing.T) {
	cases := []struct {
		username   string
		password   string
		iterations int
		want       string
	}{
		{"tester", "test", 10240, "907e891cbc17341ab1083559dbd23d14"},
		{"admin", "password", 10240, "2a452f112811091b4efcb5ae454fdf21"},
		{"Administrator", "123456", 10240, "98ef9a3c2d2693655f536bd4dabcef4f"},
		{"tester", "test", 4096, "d4f7282cda0c2a7bfc2804aaeedbee04"},
		{"alice", "Test1234", 4096, "ea882fceb12bf84760a3997f6da8f636"},
	}
	for _, c := range cases {
		t.Run(c.username+"/"+itoa(c.iterations), func(t *testing.T) {
			h, err := DCC2(c.username, c.password, c.iterations)
			if err != nil {
				t.Fatalf("DCC2 报错: %v", err)
			}
			if got := hex.EncodeToString(h); got != c.want {
				t.Errorf("DCC2(%s,%s,%d) = %s，期望 %s",
					c.username, c.password, c.iterations, got, c.want)
			}
		})
	}
}

// TestNetNTLMV2 覆盖 hashcat -m 5600 官方示例与 Responder 抓包样例。
func TestNetNTLMV2(t *testing.T) {
	cases := []struct {
		name      string
		username  string
		password  string
		domain    string
		challenge string
		blob      string
		want      string
	}{
		{
			// hashcat -m 5600 官方示例（pypykatz tests/test_crypto_netntlmv2.py 的 'hashcat' 用例）
			name:      "hashcat-official",
			username:  "0UL5G37JOI0SX",
			password:  "hashcat",
			domain:    "6VB1IS0KA74",
			challenge: "ebe1afa18b7fbfa6",
			blob:      "010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700",
			want:      "aab8bf8675658dd2a939458a1077ba08",
		},
		{
			// 空密码用例（pypykatz 测试 'emptypass'）
			name:      "responder-emptypass",
			username:  "empty",
			password:  "",
			domain:    "qemu-win11",
			challenge: "03029db451c5af83",
			blob:      "0101000000000000802C210211C8DC01421071C8EF178B7E00000000020008004600560030004E0001001E00570049004E002D0037004A004B00360032004E0033004300540044005A0004003400570049004E002D0037004A004B00360032004E0033004300540044005A002E004600560030004E002E004C004F00430041004C00030014004600560030004E002E004C004F00430041004C00050014004600560030004E002E004C004F00430041004C0007000800802C210211C8DC0106000400020000000800300030000000000000000100000000200000A00C7790B0B61A30A8A72D480404C90EBCECAE532C82AA612B9D8DE77106B4040A001000000000000000000000000000000000000900240063006900660073002F003100390032002E003100360038002E003100320031002E0031000000000000000000",
			want:      "35e43e6d405a59e1d241cacbf38075d6",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, err := NetNTLMV2(c.username, c.password, c.domain, c.challenge, c.blob)
			if err != nil {
				t.Fatalf("NetNTLMV2 报错: %v", err)
			}
			if got := hex.EncodeToString(h); got != c.want {
				t.Errorf("NetNTLMV2 = %s，期望 %s", got, c.want)
			}
		})
	}
}

// TestNetNTLMV2BadHex 确认非法十六进制挑战值/Blob 明确报错。
func TestNetNTLMV2BadHex(t *testing.T) {
	if _, err := NetNTLMV2("alice", "password", "CORP", "zz", "00"); err == nil {
		t.Error("非法挑战值应报错")
	}
	if _, err := NetNTLMV2("alice", "password", "CORP", "00", "zz"); err == nil {
		t.Error("非法 Blob 应报错")
	}
	if _, err := NetNTLMV2("alice", "password", "CORP", "zz", "zz"); !errors.Is(err, errBadHex) {
		t.Errorf("错误应为 errBadHex，实际 %v", err)
	}
}

// TestParseSelectedTypes 校验类型解析与默认值。
func TestParseSelectedTypes(t *testing.T) {
	// 未指定 -> 默认 lm,nt，且保持该输出顺序
	sel, err := parseSelectedTypes(nil)
	if err != nil {
		t.Fatalf("parseSelectedTypes(nil) 报错: %v", err)
	}
	if len(sel.order) != 2 || sel.order[0] != HashLM || sel.order[1] != HashNT {
		t.Errorf("默认类型 = %v，期望 [LM NT]", sel.order)
	}

	// 逗号分隔 + 重复指定 + 大小写不敏感 + 去重
	var tl typeList
	for _, v := range []string{"nt,LM", "dcc2", "nt", "NetNTLMv2"} {
		if err := tl.Set(v); err != nil {
			t.Fatalf("typeList.Set(%q) 报错: %v", v, err)
		}
	}
	sel, err = parseSelectedTypes(tl)
	if err != nil {
		t.Fatalf("parseSelectedTypes 报错: %v", err)
	}
	if len(sel.order) != 4 {
		t.Fatalf("类型数 = %d，期望 4", len(sel.order))
	}
	if sel.order[0] != HashNT || sel.order[1] != HashLM || sel.order[2] != HashDCC2 || sel.order[3] != HashNetNTLMv2 {
		t.Errorf("类型顺序 = %v，期望 [NT LM DCC2 NetNTLMv2]", sel.order)
	}

	if _, err := parseSelectedTypes(typeList{"md5"}); err == nil {
		t.Error("未知类型应报错")
	}
}

// TestComputeRows 校验数据加工：默认 lm,nt 两行；LM 遇非 ASCII 密码时
// 只跳过该类型，NT 结果不受影响。
func TestComputeRows(t *testing.T) {
	sel, _ := parseSelectedTypes(nil)

	rows, warns := computeRows("password", sel, "", "", "", "", 10240)
	if len(warns) != 0 {
		t.Errorf("纯 ASCII 密码不应有警告: %v", warns)
	}
	if len(rows) != 2 || rows[0].Type != "LM" || rows[1].Type != "NT" {
		t.Fatalf("行 = %v，期望 [LM NT] 两行", rows)
	}
	if rows[0].Value != "e52cac67419a9a224a3b108f3fa6cb6d" {
		t.Errorf("LM 值 = %s", rows[0].Value)
	}
	if rows[1].Value != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Errorf("NT 值 = %s", rows[1].Value)
	}

	// 非 ASCII 密码：LM 失败被记入警告，NT 正常输出
	rows, warns = computeRows("密码", sel, "", "", "", "", 10240)
	if len(warns) != 1 {
		t.Errorf("警告数 = %d，期望 1（LM 失败）", len(warns))
	}
	if len(rows) != 1 || rows[0].Type != "NT" {
		t.Errorf("行 = %v，期望只剩 NT", rows)
	}
}

// TestComputeRowNetNTLMv2 校验 NetNTLMv2 输出的完整 hashcat 行。
func TestComputeRowNetNTLMv2(t *testing.T) {
	row, err := computeRow(HashNetNTLMv2, "hashcat", "0UL5G37JOI0SX", "6VB1IS0KA74",
		"ebe1afa18b7fbfa6", "010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700", 10240)
	if err != nil {
		t.Fatalf("computeRow(NetNTLMv2) 报错: %v", err)
	}
	want := "0UL5G37JOI0SX::6VB1IS0KA74:ebe1afa18b7fbfa6:aab8bf8675658dd2a939458a1077ba08:010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700"
	if row.Value != want {
		t.Errorf("NetNTLMv2 行 = %s，期望 %s", row.Value, want)
	}
}

// TestValidatePrereqs 校验各类型的前置参数检查。
func TestValidatePrereqs(t *testing.T) {
	var tl typeList
	for _, v := range []string{"lm", "nt", "ntlmv2", "dcc", "dcc2", "netntlmv2"} {
		if err := tl.Set(v); err != nil {
			t.Fatalf("typeList.Set(%q) 报错: %v", v, err)
		}
	}
	selAll, err := parseSelectedTypes(tl)
	if err != nil {
		t.Fatalf("parseSelectedTypes 报错: %v", err)
	}
	if err := validatePrereqs(selAll, "", "", "", ""); err == nil {
		t.Error("缺少用户名应报错")
	}
	if err := validatePrereqs(selAll, "alice", "", "", ""); err == nil {
		t.Error("缺少域名应报错")
	}
	if err := validatePrereqs(selAll, "alice", "CORP", "", ""); err == nil {
		t.Error("缺少挑战值/Blob 应报错")
	}
	if err := validatePrereqs(selAll, "alice", "CORP", "00", "00"); err != nil {
		t.Errorf("参数齐备仍报错: %v", err)
	}

	// 只选 lm,nt 时无需任何前置参数
	selBase, _ := parseSelectedTypes(nil)
	if err := validatePrereqs(selBase, "", "", "", ""); err != nil {
		t.Errorf("lm,nt 不需要前置参数: %v", err)
	}
}

// TestCollectPasswords 校验密码汇总：顺序保持、去重、空行与空密码忽略。
func TestCollectPasswords(t *testing.T) {
	out, err := collectPasswords(passwordList{"a", "a", ""}, "")
	if err != nil {
		t.Fatalf("collectPasswords 报错: %v", err)
	}
	if len(out) != 1 || out[0] != "a" {
		t.Errorf("内联密码 = %v，期望 [a]", out)
	}
}

// itoa 测试辅助：把迭代次数拼进子测试名。
func itoa(n int) string { return strconv.Itoa(n) }
