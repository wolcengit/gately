package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"testing"
)

// 普通账户按模块授权访问：只能查看/管理被授权的模块；账号、令牌、备份与系统设置
// 等系统级接口一律拒绝（即使持有 "*" 授权也不能提权）；管理员调整授权后已登录会话立即生效。
func TestUserAccountScopes(t *testing.T) {
	_, srv, admin := loginApp(t)

	// 可授权的权限域与 API 令牌共用一套定义
	code, body := doJSON(t, admin, "GET", srv.URL+"/api/account/scopes", nil)
	if code != 200 {
		t.Fatalf("管理员应能读取权限域 %d %s", code, body)
	}
	var domains []struct {
		ID      string `json:"id"`
		Builtin bool   `json:"builtin"`
	}
	if err := json.Unmarshal(body, &domains); err != nil {
		t.Fatal(err)
	}
	hasPortforward := false
	for _, d := range domains {
		if d.ID == "portforward" && !d.Builtin {
			hasPortforward = true
		}
	}
	if !hasPortforward {
		t.Fatalf("权限域应包含功能模块 portforward: %s", body)
	}

	// 创建时只授予 portforward:read
	code, body = doJSON(t, admin, "POST", srv.URL+"/api/account/users", map[string]any{
		"username": "scoped", "password": "tide-Lamp-47-oak", "scopes": []string{"portforward:read"},
	})
	if code != 200 || !bytes.Contains(body, []byte(`"portforward:read"`)) {
		t.Fatalf("创建带授权的普通账户失败 %d %s", code, body)
	}
	var users []struct {
		Username string   `json:"username"`
		Role     string   `json:"role"`
		Scopes   []string `json:"scopes"`
	}
	if err := json.Unmarshal(body, &users); err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Role != "user" || len(users[0].Scopes) != 1 || users[0].Scopes[0] != "portforward:read" {
		t.Fatalf("账号列表应返回角色与授权: %s", body)
	}

	jar, _ := cookiejar.New(nil)
	user := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if code, body := doJSON(t, user, "POST", srv.URL+"/api/login", map[string]string{"username": "scoped", "password": "tide-Lamp-47-oak"}); code != 200 {
		t.Fatalf("普通账户登录失败 %d %s", code, body)
	}
	assertSession := func(want string) {
		t.Helper()
		code, body := doJSON(t, user, "GET", srv.URL+"/api/session", nil)
		if code != 200 || !bytes.Contains(body, []byte(`"role":"user"`)) || !bytes.Contains(body, []byte(want)) {
			t.Fatalf("会话授权异常 %d %s（期望包含 %s）", code, body, want)
		}
	}
	assertSession(`"scopes":["portforward:read"]`)

	// 授权模块可读
	if code, body := doJSON(t, user, "GET", srv.URL+"/api/portforward/rules", nil); code != 200 {
		t.Fatalf("授权模块应可查看 %d %s", code, body)
	}
	// 未授权模块不可读；授权模块只有读权限时不能写
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/ddns/tasks"},
		{"POST", "/api/portforward/rules"},
		{"PUT", "/api/portforward/rules-enable"},
	} {
		if code, body := doJSON(t, user, c.method, srv.URL+c.path, nil); code != 403 {
			t.Errorf("未授权操作 %s %s 应返回 403，实际 %d %s", c.method, c.path, code, body)
		}
	}
	// 系统级接口始终拒绝，权限域列表也只有管理员能读取
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/account/users"},
		{"GET", "/api/account/scopes"},
		{"GET", "/api/tokens"},
		{"GET", "/api/audit"},
		{"GET", "/api/system/backup"},
		{"PUT", "/api/system/settings"},
	} {
		if code, body := doJSON(t, user, c.method, srv.URL+c.path, nil); code != 403 {
			t.Errorf("系统级接口 %s %s 应返回 403，实际 %d %s", c.method, c.path, code, body)
		}
	}
	// 状态接口可读，但模块列表按授权过滤
	assertModules := func(want int) {
		t.Helper()
		code, body := doJSON(t, user, "GET", srv.URL+"/api/status", nil)
		if code != 200 {
			t.Fatalf("状态接口应可读 %d %s", code, body)
		}
		var st struct {
			Modules []struct {
				ID string `json:"id"`
			} `json:"modules"`
		}
		if err := json.Unmarshal(body, &st); err != nil {
			t.Fatal(err)
		}
		if len(st.Modules) != want {
			t.Fatalf("状态中的模块数应为 %d，实际 %d: %s", want, len(st.Modules), body)
		}
		if want > 0 && st.Modules[0].ID != "portforward" {
			t.Fatalf("应只列出被授权的模块: %s", body)
		}
	}
	assertModules(1)

	// 管理员改成写权限：已登录会话无需重新登录，立即可以写
	code, body = doJSON(t, admin, "PUT", srv.URL+"/api/account/users/scoped/scopes", map[string]any{"scopes": []string{"portforward:write"}})
	if code != 200 || !bytes.Contains(body, []byte(`"portforward:write"`)) {
		t.Fatalf("修改授权失败 %d %s", code, body)
	}
	assertSession(`"scopes":["portforward:write"]`)
	rule := map[string]any{"name": "x", "enable": false, "protocols": []string{"tcp4"}, "listenAddress": "127.0.0.1",
		"listenPorts": strconv.Itoa(freeTCPPort(t)), "targetAddresses": []string{"127.0.0.1"}, "targetPorts": "80"}
	if code, body := doJSON(t, user, "POST", srv.URL+"/api/portforward/rules", rule); code != 200 {
		t.Fatalf("改为写权限后应能创建规则 %d %s", code, body)
	}
	if code, _ := doJSON(t, user, "GET", srv.URL+"/api/portforward/rules", nil); code != 200 {
		t.Fatalf("写权限应包含读权限，实际 %d", code)
	}

	// 撤销全部授权后，连授权过的模块也不能读；状态接口仍可访问但不再列出模块
	code, body = doJSON(t, admin, "PUT", srv.URL+"/api/account/users/scoped/scopes", map[string]any{"scopes": []string{}})
	if code != 200 {
		t.Fatalf("撤销授权失败 %d %s", code, body)
	}
	assertSession(`"scopes":[]`)
	if code, _ := doJSON(t, user, "GET", srv.URL+"/api/portforward/rules", nil); code != 403 {
		t.Fatalf("撤销授权后不应能读取模块，实际 %d", code)
	}
	assertModules(0)

	// 非法权限被拒绝；不存在的账号返回 404
	for _, bad := range [][]string{{"nosuch:read"}, {"portforward:exec"}, {"portforward:read", "*:write", "portforward:read"}} {
		if len(bad) == 3 { // 去重排序：合法权限应被接受
			code, body = doJSON(t, admin, "PUT", srv.URL+"/api/account/users/scoped/scopes", map[string]any{"scopes": bad})
			if code != 200 || !bytes.Contains(body, []byte(`"*:write","portforward:read"`)) {
				t.Fatalf("重复权限应去重排序 %d %s", code, body)
			}
			continue
		}
		if code, _ := doJSON(t, admin, "PUT", srv.URL+"/api/account/users/scoped/scopes", map[string]any{"scopes": bad}); code != 400 {
			t.Errorf("无效权限 %v 应返回 400，实际 %d", bad, code)
		}
	}
	if code, _ := doJSON(t, admin, "PUT", srv.URL+"/api/account/users/nobody/scopes", map[string]any{"scopes": []string{"*:read"}}); code != 404 {
		t.Fatalf("不存在的账号应返回 404，实际 %d", code)
	}
}

// 持有 "*" 授权的普通账户也不能访问账号、令牌与备份等系统级接口，
// 且不能借授权创建或修改其他账号（授权只覆盖功能模块）。
func TestUserAccountCannotEscalate(t *testing.T) {
	_, srv, admin := loginApp(t)
	if code, body := doJSON(t, admin, "POST", srv.URL+"/api/account/users", map[string]any{
		"username": "power", "password": "tide-Lamp-47-oak", "scopes": []string{"*"},
	}); code != 200 {
		t.Fatalf("创建账户失败 %d %s", code, body)
	}
	jar, _ := cookiejar.New(nil)
	user := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if code, body := doJSON(t, user, "POST", srv.URL+"/api/login", map[string]string{"username": "power", "password": "tide-Lamp-47-oak"}); code != 200 {
		t.Fatalf("登录失败 %d %s", code, body)
	}
	// 功能模块的读写都可用
	if code, _ := doJSON(t, user, "GET", srv.URL+"/api/portforward/rules", nil); code != 200 {
		t.Fatalf("全部授权应能读取模块，实际 %d", code)
	}
	if code, _ := doJSON(t, user, "POST", srv.URL+"/api/portforward/rules", map[string]any{"name": "x"}); code == 403 {
		t.Fatal("全部授权不应被角色守卫拒绝")
	}
	// 系统级接口一律拒绝
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/account/users"},
		{"POST", "/api/account/users"},
		{"PUT", "/api/account/users/power/scopes"},
		{"GET", "/api/tokens"},
		{"GET", "/api/system/backup"},
		{"POST", "/api/system/restart"},
	} {
		if code, body := doJSON(t, user, c.method, srv.URL+c.path, nil); code != 403 {
			t.Errorf("账户不得提权访问 %s %s，实际 %d %s", c.method, c.path, code, body)
		}
	}
}
