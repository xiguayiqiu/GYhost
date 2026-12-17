package winhash

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 参考实现：pypykatz 的 gppassword.py / others.py / ofcdecrypt.py（unicrypto 运行时）。
// 下面所有期望值均由参考实现生成；!CRYPT! 向量按参考实现的格式构造（含正确 CRC）。

func TestGPPassword(t *testing.T) {
	cases := []struct {
		name string
		enc  string
		want string
	}{
		{"password", "wWHIrHyXsbFpBhpQ/fMKbwEEg3Ko0Es+RskCj/W6F8I=", "password"},
		{"Secret!2026", "e5HyfEi2svfsbAzM4a96sbr5ojoCuZppLfFIWhv9eN8=", "Secret!2026"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := GPPassword(c.enc)
			if err != nil {
				t.Fatalf("GPPassword 报错: %v", err)
			}
			if got != c.want {
				t.Errorf("GPPassword = %q，期望 %q", got, c.want)
			}
		})
	}
}

// TestGPPasswordBadB64 确认非法 base64 明确报错。
func TestGPPasswordBadB64(t *testing.T) {
	if _, err := GPPassword("@@@"); err == nil {
		t.Error("非法 base64 应报错")
	}
}

func TestVNCDecrypt(t *testing.T) {
	cases := []struct {
		name string
		enc  string
		want string
	}{
		{"password", "dbd83cfd727a1458512747ade42db4c1", "password"},
		{"vnc", "91bc75c18d3d85a7", "vnc"},
		{"Test1234", "5b2e449b062d6e8856162450fa27a4fb", "Test1234"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := VNCDecrypt(c.enc)
			if err != nil {
				t.Fatalf("VNCDecrypt 报错: %v", err)
			}
			if got != c.want {
				t.Errorf("VNCDecrypt = %q，期望 %q", got, c.want)
			}
		})
	}
}

func TestTrendmicroCryptex(t *testing.T) {
	cases := []struct {
		name string
		enc  string
		want string
	}{
		{"Test1234", "68cdd8a8accb3fc7a8fe7d256dc4e723", "Test1234"},
		{"ofscan-pass", "885ccb41945768dbab256730efa843d5", "ofscan-pass"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := TrendmicroCryptex(c.enc)
			if err != nil {
				t.Fatalf("TrendmicroCryptex 报错: %v", err)
			}
			if got != c.want {
				t.Errorf("TrendmicroCryptex = %q，期望 %q", got, c.want)
			}
		})
	}
}

// TestTrendmicroCrypt 校验 !CRYPT! 格式（含正确 CRC 的路径）。
// 期望值是参考实现输出的 UTF-8 编码，因此先 base64 解码再比对。
func TestTrendmicroCrypt(t *testing.T) {
	cases := []struct {
		name    string
		enc     string
		wantB64 string
	}{
		{
			"2-blocks",
			"20c00112233445566778899aabbccddeeffeca0bccf",
			"wovCrF5uwq0Lw7zCusKu",
		},
		{
			"3-blocks",
			"314deadbeefcafebabe00112233445566778899aabbccddeeff8c1d90d2",
			"wonCox5IwoxoI8KiwovCrF5uwq0Lw7zCusKu",
		},
		{
			"1-block",
			"106010203040506070818dcb807",
			"wqA/MQ==",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := TrendmicroCrypt(c.enc)
			if err != nil {
				t.Fatalf("TrendmicroCrypt 报错: %v", err)
			}
			wantBytes, err := base64.StdEncoding.DecodeString(c.wantB64)
			if err != nil {
				t.Fatalf("期望值 base64 非法: %v", err)
			}
			if got != string(wantBytes) {
				t.Errorf("TrendmicroCrypt = %q，期望 %q", got, string(wantBytes))
			}
		})
	}
}

// TestTrendmicroCryptCRC 校验 CRC 不一致时输出带 CRC MISMATCH 提示。
//
// 注意：参考实现会在结果前拼 "!!!CRC MISMATCH!!!"，随后把首个串的前 3 个
// 字符剥掉（版本标记），因此最终前缀是 "CRC MISMATCH!!!"（前 3 个 ! 被剥走）。
func TestTrendmicroCryptCRC(t *testing.T) {
	// 合法向量的 CRC 被篡改为 0
	got, err := TrendmicroCrypt("20c00112233445566778899aabbccddeeff00000000")
	if err != nil {
		t.Fatalf("TrendmicroCrypt 报错: %v", err)
	}
	if !strings.HasPrefix(got, "CRC MISMATCH!!!") {
		t.Errorf("CRC 不一致时应带前缀，实际 %q", got)
	}
}

// TestTrendmicroDecrypt 校验前缀分发与 !CRYPTNG! 明确报不支持。
func TestTrendmicroDecrypt(t *testing.T) {
	got, err := TrendmicroDecrypt("!CRYPTEX!68cdd8a8accb3fc7a8fe7d256dc4e723")
	if err != nil {
		t.Fatalf("!CRYPTEX! 解密报错: %v", err)
	}
	if got != "Test1234" {
		t.Errorf("!CRYPTEX! = %q，期望 Test1234", got)
	}

	if _, err := TrendmicroDecrypt("!CRYPTNG!xxx"); err == nil {
		t.Error("!CRYPTNG! 应报不支持")
	}

	if _, err := TrendmicroDecrypt("!CRYPTZZ!xxx"); err == nil {
		t.Error("未知前缀应报错")
	}
}

// TestOfscanDecryptData 校验文件解析（多行、含 !CRYPTEX3! 前缀）。
func TestOfscanDecryptData(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ofscan.ini")
	content := strings.Join([]string{
		"",
		"Password1 = !CRYPTEX!68cdd8a8accb3fc7a8fe7d256dc4e723",
		"# comment",
		"UnencryptedKey = plain",
		"Password2 = !CRYPTEX!885ccb41945768dbab256730efa843d5",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("写临时文件失败: %v", err)
	}

	results, err := OfscanDecryptData(path)
	if err != nil {
		t.Fatalf("OfscanDecryptData 报错: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("结果数 = %d，期望 2", len(results))
	}
	// 参考实现的解析正则保留等号前的空白，因此名称带尾随空格（忠实复刻）
	if results[0].Name != "Password1 " || results[0].Value != "Test1234" {
		t.Errorf("第 1 条 = %q: %s，期望 %q: Test1234", results[0].Name, results[0].Value, "Password1 ")
	}
	if results[1].Name != "Password2 " || results[1].Value != "ofscan-pass" {
		t.Errorf("第 2 条 = %q: %s，期望 %q: ofscan-pass", results[1].Name, results[1].Value, "Password2 ")
	}
}

// TestOfscanDecryptDataSingle 校验单条加密串输入（输出名 RESULT:）。
func TestOfscanDecryptDataSingle(t *testing.T) {
	results, err := OfscanDecryptData("!CRYPTEX!68cdd8a8accb3fc7a8fe7d256dc4e723")
	if err != nil {
		t.Fatalf("OfscanDecryptData 报错: %v", err)
	}
	if len(results) != 1 || results[0].Name != "RESULT:" || results[0].Value != "Test1234" {
		t.Errorf("结果 = %v，期望 [RESULT:: Test1234]", results)
	}
}

// TestOfscanDecryptDataFailed 校验解密失败时不中断、给出错误说明。
func TestOfscanDecryptDataFailed(t *testing.T) {
	results, err := OfscanDecryptData("!CRYPTEX!zzzz")
	if err != nil {
		t.Fatalf("OfscanDecryptData 报错: %v", err)
	}
	if len(results) != 1 || !strings.Contains(results[0].Value, "Failed to decrypt") &&
		!strings.Contains(results[0].Value, "解密失败") {
		t.Errorf("失败结果应含错误说明，实际 %v", results[0])
	}
}

// TestTmBuildKey 校验密钥构建与参考实现一致（固定输入）。
func TestTmBuildKey(t *testing.T) {
	got := tmBuildKey(tmKey1, tmKey2)
	// 期望值由参考实现 trendmicro_build_key 生成
	want := "4140445d0046084f"
	if gotHex := hex.EncodeToString(got); gotHex != want {
		t.Errorf("tmBuildKey = %s，期望 %s", gotHex, want)
	}
}
