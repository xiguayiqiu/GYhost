// SAM/SYSTEM 提取的单元测试。期望值由 pypykatz 参考实现对
// ../Test/SAM.save、../Test/SYSTEM.save 生成；文件缺失时跳过。
package winhash

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// testFile 定位 Test 目录下的取证样本；不存在时返回 ""。
func testFile(t *testing.T, name string) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "Test", name),
		filepath.Join(os.Getenv("HOME"), "GY-Projets", "Test", name),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// readTestFile 读取取证样本，缺失时跳过测试。
func readTestFile(t *testing.T, name string) []byte {
	t.Helper()
	p := testFile(t, name)
	if p == "" {
		t.Skipf("缺少测试样本 %s", name)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", p, err)
	}
	return data
}

func TestSystemHive(t *testing.T) {
	data := readTestFile(t, "SYSTEM.save")
	si, err := SystemHive(data)
	if err != nil {
		t.Fatalf("SystemHive 失败: %v", err)
	}
	if si.CurrentControlSet != "ControlSet001" {
		t.Errorf("CurrentControlSet = %q, 期望 ControlSet001", si.CurrentControlSet)
	}
	if si.MachineName != "DESKTOP-9CH4P56" {
		t.Errorf("MachineName = %q, 期望 DESKTOP-9CH4P56", si.MachineName)
	}
	if si.BootKey != "a71f8bd207158261b563c0fe5615a6b8" {
		t.Errorf("BootKey = %q, 期望 a71f8bd207158261b563c0fe5615a6b8", si.BootKey)
	}
}

func TestSAMHive(t *testing.T) {
	sysData := readTestFile(t, "SYSTEM.save")
	si, err := SystemHive(sysData)
	if err != nil {
		t.Fatalf("SystemHive 失败: %v", err)
	}
	bootkey, err := hex.DecodeString(si.BootKey)
	if err != nil {
		t.Fatalf("BootKey 解码失败: %v", err)
	}
	samData := readTestFile(t, "SAM.save")
	res, err := SAMHive(samData, bootkey)
	if err != nil {
		t.Fatalf("SAMHive 失败: %v", err)
	}

	if res.MachineSID != "S-1-5-21-2064365214-1021704254-3282428794" {
		t.Errorf("MachineSID = %q", res.MachineSID)
	}
	if res.HBootKey != "55619c14947f3e1bd30011a596e0cd7710101010101010101010101010101010" {
		t.Errorf("HBootKey = %q", res.HBootKey)
	}

	want := []SAMSecret{
		{User: "Administrator", RID: 500, LM: "aad3b435b51404eeaad3b435b51404ee", NT: "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{User: "Guest", RID: 501, LM: "aad3b435b51404eeaad3b435b51404ee", NT: "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{User: "DefaultAccount", RID: 503, LM: "aad3b435b51404eeaad3b435b51404ee", NT: "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{User: "WDAGUtilityAccount", RID: 504, LM: "aad3b435b51404eeaad3b435b51404ee", NT: "2087b532d10fcde86e6172fdcc088740"},
		{User: "yiqiu", RID: 1001, LM: "aad3b435b51404eeaad3b435b51404ee", NT: "32ed87bdb5fdc5e9cba88547376818d4"},
	}
	if len(res.Users) != len(want) {
		t.Fatalf("用户数 = %d, 期望 %d", len(res.Users), len(want))
	}
	for i, w := range want {
		got := res.Users[i]
		if got.User != w.User || got.RID != w.RID || got.LM != w.LM || got.NT != w.NT {
			t.Errorf("用户[%d] = {%s %d %s %s}, 期望 {%s %d %s %s}",
				i, got.User, got.RID, got.LM, got.NT, w.User, w.RID, w.LM, w.NT)
		}
	}
}
