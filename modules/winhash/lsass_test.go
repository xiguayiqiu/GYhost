// LSASS minidump 提取的单元测试。期望值由 pypykatz 参考实现对
// ../Test/lsass.dmp 生成；文件缺失时跳过。
package winhash

import (
	"testing"
)

func TestParseLSASS(t *testing.T) {
	data := readTestFile(t, "lsass.dmp")
	res, err := ParseLSASS(data)
	if err != nil {
		t.Fatalf("ParseLSASS 失败: %v", err)
	}

	if res.Arch != "x64" {
		t.Errorf("Arch = %q, 期望 x64", res.Arch)
	}
	if res.BuildNumber != 19045 {
		t.Errorf("BuildNumber = %d, 期望 19045", res.BuildNumber)
	}

	// 找到 yiqiu 会话并校验 MSV 凭证（与 pypykatz 参考输出一致）。
	var yiqiu *LogonSession
	for i := range res.Sessions {
		s := &res.Sessions[i]
		if s.Username == "yiqiu" && len(s.MSVCreds) > 0 {
			yiqiu = s
			break
		}
	}
	if yiqiu == nil {
		t.Fatalf("未找到含 MSV 凭证的 yiqiu 会话（共 %d 个会话）", len(res.Sessions))
	}

	if yiqiu.SID != "S-1-5-21-2064365214-1021704254-3282428794-1001" {
		t.Errorf("SID = %q", yiqiu.SID)
	}
	if yiqiu.DomainName != "DESKTOP-9CH4P56" {
		t.Errorf("DomainName = %q", yiqiu.DomainName)
	}

	cr := yiqiu.MSVCreds[0]
	if cr.Username != "yiqiu" {
		t.Errorf("Username = %q", cr.Username)
	}
	if cr.NThash != "32ed87bdb5fdc5e9cba88547376818d4" {
		t.Errorf("NThash = %q, 期望 32ed87bdb5fdc5e9cba88547376818d4", cr.NThash)
	}
	if cr.SHAHash != "6ed5833cf35286ebf8662b7b5949f0d742bbec3f" {
		t.Errorf("SHAHash = %q, 期望 6ed5833cf35286ebf8662b7b5949f0d742bbec3f", cr.SHAHash)
	}
	if cr.DPAPI != "6ed5833cf35286ebf8662b7b5949f0d742bbec3f" {
		t.Errorf("DPAPI = %q", cr.DPAPI)
	}
	if cr.LMHash != "00000000000000000000000000000000" {
		t.Errorf("LMHash = %q, 期望全零（报告层显示为 NA）", cr.LMHash)
	}
}

// findSessionByUser 按用户名查找第一个会话。
func findSessionByUser(sessions []LogonSession, user string) *LogonSession {
	for i := range sessions {
		if sessions[i].Username == user {
			return &sessions[i]
		}
	}
	return nil
}

// TestParseLSASS_Packages 校验各认证包凭证（期望值由 pypykatz 参考输出生成）。
func TestParseLSASS_Packages(t *testing.T) {
	data := readTestFile(t, "lsass.dmp")
	res, err := ParseLSASS(data)
	if err != nil {
		t.Fatalf("ParseLSASS 失败: %v", err)
	}

	// 会话数与参考一致（10 个有效会话）。
	if len(res.Sessions) != 10 {
		t.Fatalf("会话数 = %d, 期望 10", len(res.Sessions))
	}

	// ---- wdigest ----
	// yiqiu 会话含 1 条 wdigest；其余机器账号会话各 1 条（DESKTOP-9CH4P56$/WORKGROUP）。
	yiqiu := findSessionByUser(res.Sessions, "yiqiu")
	if yiqiu == nil {
		t.Fatal("未找到 yiqiu 会话")
	}
	if len(yiqiu.WDIGESTCreds) != 1 {
		t.Fatalf("yiqiu 会话 wdigest 数 = %d, 期望 1", len(yiqiu.WDIGESTCreds))
	}
	wd := yiqiu.WDIGESTCreds[0]
	if wd.Username != "yiqiu" || wd.DomainName != "DESKTOP-9CH4P56" {
		t.Errorf("wdigest = {%s %s}, 期望 {yiqiu DESKTOP-9CH4P56}", wd.Username, wd.DomainName)
	}

	// 机器账号会话（996/999）的 wdigest。
	for _, sid := range []uint64{996, 999} {
		s := &res.Sessions[0]
		for i := range res.Sessions {
			if res.Sessions[i].AuthID == sid {
				s = &res.Sessions[i]
			}
		}
		if len(s.WDIGESTCreds) != 1 {
			t.Fatalf("会话 %d wdigest 数 = %d, 期望 1", sid, len(s.WDIGESTCreds))
		}
		wd := s.WDIGESTCreds[0]
		if wd.Username != "DESKTOP-9CH4P56$" || wd.DomainName != "WORKGROUP" {
			t.Errorf("会话 %d wdigest = {%s %s}", sid, wd.Username, wd.DomainName)
		}
	}

	// ---- kerberos ----
	// 5 条：yiqiu×2、LOCAL SERVICE(997)、996、999。
	kerbCount := 0
	for _, s := range res.Sessions {
		kerbCount += len(s.KerberosCreds)
	}
	if kerbCount != 5 {
		t.Errorf("kerberos 凭证总数 = %d, 期望 5", kerbCount)
	}
	if len(yiqiu.KerberosCreds) != 1 || yiqiu.KerberosCreds[0].DomainName != "DESKTOP-9CH4P56" {
		t.Errorf("yiqiu kerberos = %+v", yiqiu.KerberosCreds)
	}
	for _, sid := range []uint64{996, 999} {
		s := &res.Sessions[0]
		for i := range res.Sessions {
			if res.Sessions[i].AuthID == sid {
				s = &res.Sessions[i]
			}
		}
		if len(s.KerberosCreds) != 1 {
			t.Fatalf("会话 %d kerberos 数 = %d, 期望 1", sid, len(s.KerberosCreds))
		}
		kc := s.KerberosCreds[0]
		if kc.Username != "desktop-9ch4p56$" || kc.DomainName != "WORKGROUP" {
			t.Errorf("会话 %d kerberos = {%s %s}", sid, kc.Username, kc.DomainName)
		}
	}

	// ---- dpapi ----
	// 参考：yiqiu 会话 3 条、机器账号 999 会话 3 条。
	dpapiCount := 0
	for _, s := range res.Sessions {
		dpapiCount += len(s.DPAPICreds)
	}
	if dpapiCount != 6 {
		t.Errorf("dpapi 凭证总数 = %d, 期望 6", dpapiCount)
	}
	if len(yiqiu.DPAPICreds) != 3 {
		t.Fatalf("yiqiu dpapi 数 = %d, 期望 3", len(yiqiu.DPAPICreds))
	}
	wantGUIDs := map[string]string{
		"50f2e72a-5eb3-47a9-90f4-d78972830fa4": "c5f4047aa5faf858edd09dfc5de3546081146fa9",
		"8e81e797-c5be-4855-93ff-dac5349c830f": "b1f2601987e3fb01d1edb74f65466bb8a8663372",
		"cfc0f8d0-5be3-4551-81ed-95f57b21dc70": "350cc69b4e559d5703502171d1980c6d31942b99",
	}
	for _, c := range yiqiu.DPAPICreds {
		want, ok := wantGUIDs[c.KeyGUID]
		if !ok {
			t.Errorf("yiqiu dpapi 出现意外 key_guid %q", c.KeyGUID)
			continue
		}
		if c.SHA1MasterKey != want {
			t.Errorf("key_guid %s sha1 = %s, 期望 %s", c.KeyGUID, c.SHA1MasterKey, want)
		}
	}
}
