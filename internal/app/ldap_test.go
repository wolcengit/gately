package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"testing"

	"github.com/wangwanjie/gately/internal/auth"
	"github.com/wangwanjie/gately/internal/crud"
)

// xxx@yyyy 账户通过 /api/account/users 创建，登录时走 LDAP 验证；
// 会话、角色、模块授权与账号管理接口的表现与普通账户完全一致。
func TestLDAPAccountAPI(t *testing.T) {
	a, srv, admin := loginApp(t)
	a.auth.SetLDAP(auth.LDAPConfig{Enable: true, URL: "ldaps://dc.example.com:636", BaseDN: "dc=example,dc=com"})
	a.auth.SetLDAPVerifierForTesting(func(_ auth.LDAPConfig, user, password string) (bool, error) {
		return user == "alice@example.com" && password == "ldap-secret", nil
	})

	code, body := doJSON(t, admin, "POST", srv.URL+"/api/account/users", map[string]any{
		"username": "alice@example.com", "auth": "ldap", "scopes": []string{"portforward:read"},
	})
	if code != 200 || !bytes.Contains(body, []byte(`"auth":"ldap"`)) {
		t.Fatalf("创建 LDAP 账户失败 %d %s", code, body)
	}

	jar, _ := cookiejar.New(nil)
	user := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if code, body := doJSON(t, user, "POST", srv.URL+"/api/login", map[string]string{
		"username": "alice@example.com", "password": "ldap-secret",
	}); code != 200 {
		t.Fatalf("LDAP 账户登录失败 %d %s", code, body)
	}
	code, body = doJSON(t, user, "GET", srv.URL+"/api/session", nil)
	if code != 200 || !bytes.Contains(body, []byte(`"role":"user"`)) ||
		!bytes.Contains(body, []byte(`"scopes":["portforward:read"]`)) {
		t.Fatalf("LDAP 会话应与普通账户一致 %d %s", code, body)
	}
	// 授权模块可读，账号管理等系统级接口仍按普通账户拒绝
	if code, body := doJSON(t, user, "GET", srv.URL+"/api/portforward/rules", nil); code != 200 {
		t.Errorf("授权模块应可查看 %d %s", code, body)
	}
	if code, body := doJSON(t, user, "GET", srv.URL+"/api/account/users", nil); code != 403 {
		t.Errorf("系统级接口仍应拒绝普通账户 %d %s", code, body)
	}
	// 错误密码
	wrong, _ := cookiejar.New(nil)
	bad := &http.Client{Jar: wrong, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if code, _ := doJSON(t, bad, "POST", srv.URL+"/api/login", map[string]string{
		"username": "alice@example.com", "password": "wrong",
	}); code != 401 {
		t.Errorf("LDAP 密码错误应返回 401，实际 %d", code)
	}

	// LDAP 账户不能在 Gately 里重置密码
	code, body = doJSON(t, admin, "PUT", srv.URL+"/api/account/users/alice@example.com",
		map[string]string{"password": "tide-Lamp-47-oak"})
	if code != 400 || !bytes.Contains(body, []byte("LDAP")) {
		t.Errorf("LDAP 账户不应能重置本地密码 %d %s", code, body)
	}
	// 未知认证方式被拒绝
	code, _ = doJSON(t, admin, "POST", srv.URL+"/api/account/users", map[string]any{
		"username": "bob", "password": "tide-Lamp-47-oak", "auth": "oauth",
	})
	if code != 400 {
		t.Errorf("无效认证方式应返回 400，实际 %d", code)
	}
	// 关闭 LDAP 后不能新建此类账户（已有账户也不会回退到本地密码）
	a.auth.SetLDAP(auth.LDAPConfig{Enable: false})
	code, body = doJSON(t, admin, "POST", srv.URL+"/api/account/users", map[string]any{
		"username": "carol@example.com", "auth": "ldap",
	})
	if code != 400 || !bytes.Contains(body, []byte("LDAP")) {
		t.Errorf("未启用 LDAP 时应拒绝创建 %d %s", code, body)
	}
}

// LDAP 配置随全局设置保存：输出脱敏、明文接口可取回、提交占位符时保留旧密码，
// 保存后认证管理器立即启用（无需重启）。
func TestLDAPSettingsRoundTrip(t *testing.T) {
	a, srv, admin := loginApp(t)
	put := func(password string) (int, []byte) {
		return doJSON(t, admin, "PUT", srv.URL+"/api/system/settings", map[string]any{
			"ldap": map[string]any{
				"enable": true, "url": "ldaps://dc.example.com:636", "baseDN": "dc=example,dc=com",
				"bindDN": "cn=admin,dc=example,dc=com", "bindPassword": password,
				"userFilter": "(uid={user})", "timeoutSeconds": 5,
			},
		})
	}
	if code, body := put("s3cret"); code != 200 {
		t.Fatalf("保存 LDAP 配置失败 %d %s", code, body)
	}
	code, body := doJSON(t, admin, "GET", srv.URL+"/api/system/settings", nil)
	if code != 200 {
		t.Fatalf("读取设置失败 %d %s", code, body)
	}
	var view struct {
		LDAP struct {
			Enable       bool   `json:"enable"`
			BindPassword string `json:"bindPassword"`
		} `json:"ldap"`
	}
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatal(err)
	}
	if !view.LDAP.Enable || view.LDAP.BindPassword != crud.SecretMask {
		t.Fatalf("设置输出应脱敏且保留启用状态: %+v", view.LDAP)
	}
	code, body = doJSON(t, admin, "GET", srv.URL+"/api/system/settings/secrets", nil)
	var secrets map[string]string
	if err := json.Unmarshal(body, &secrets); err != nil {
		t.Fatal(err)
	}
	if code != 200 || secrets["ldapBindPassword"] != "s3cret" {
		t.Fatalf("明文接口应返回 LDAP 服务账号密码 %d %s", code, body)
	}
	if !a.auth.LDAPEnabled() {
		t.Fatal("保存设置后认证管理器应立即启用 LDAP")
	}
	// 界面回显脱敏占位符时保留旧密码
	if code, body := put(crud.SecretMask); code != 200 {
		t.Fatalf("提交占位符应保存成功 %d %s", code, body)
	}
	code, body = doJSON(t, admin, "GET", srv.URL+"/api/system/settings/secrets", nil)
	secrets = nil
	if err := json.Unmarshal(body, &secrets); err != nil {
		t.Fatal(err)
	}
	if secrets["ldapBindPassword"] != "s3cret" {
		t.Fatalf("占位符应还原为旧密码: %s", body)
	}
	// 坏配置不能保存
	code, body = doJSON(t, admin, "PUT", srv.URL+"/api/system/settings", map[string]any{
		"ldap": map[string]any{"enable": true, "url": "not-a-url", "baseDN": "dc=x"},
	})
	if code != 400 {
		t.Errorf("非法 LDAP 地址应返回 400，实际 %d %s", code, body)
	}
}
