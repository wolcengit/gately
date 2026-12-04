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
		// 端口转发只读授权必须覆盖全部写入口，包括单条、批量与全局设置
		{"POST", "/api/portforward/rules"},
		{"PUT", "/api/portforward/rules/rule-a"},
		{"DELETE", "/api/portforward/rules/rule-a"},
		{"PUT", "/api/portforward/rules/rule-a/enable"},
		{"PUT", "/api/portforward/rules-enable"},
		{"POST", "/api/portforward/rules-delete"},
		{"PUT", "/api/portforward/rules-order"},
		{"PUT", "/api/portforward/rules-group"},
		{"PUT", "/api/portforward/settings"},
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

// 只读账户（*:read）对所有模块的写接口都必须被拒绝：既覆盖管理界面里真实的写入口，
// 也遍历当前构建中的全部权限域，防止后续新增模块或前端漏隐藏写按钮时出现越权。
// roleGuard 挂在 /api/ 全局中间件链上，路径是否存在不影响判定。
func TestReadonlyAccountRejectsAllModuleWrites(t *testing.T) {
	_, srv, admin := loginApp(t)
	if code, body := doJSON(t, admin, "POST", srv.URL+"/api/account/users", map[string]any{
		"username": "viewer", "password": "tide-Lamp-47-oak", "scopes": []string{"*:read"},
	}); code != 200 {
		t.Fatalf("创建只读账户失败 %d %s", code, body)
	}
	jar, _ := cookiejar.New(nil)
	user := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if code, body := doJSON(t, user, "POST", srv.URL+"/api/login", map[string]string{"username": "viewer", "password": "tide-Lamp-47-oak"}); code != 200 {
		t.Fatalf("只读账户登录失败 %d %s", code, body)
	}

	// 管理界面里新增、修改、删除、启停、排序、设置等按钮实际调用的写接口（按模块逐个覆盖）
	writes := []struct{ method, path string }{
		{"POST", "/api/portforward/rules"}, {"PUT", "/api/portforward/settings"},
		{"POST", "/api/protoroute/rules"}, {"PUT", "/api/protoroute/settings"},
		{"POST", "/api/ddns/tasks"}, {"PUT", "/api/ddns/settings"},
		{"POST", "/api/guard/bans"}, {"PUT", "/api/guard/settings"},
		{"POST", "/api/knock/grants"}, {"PUT", "/api/knock/settings"},
		{"PUT", "/api/waf/settings"},
		{"POST", "/api/webservice/listeners"}, {"PUT", "/api/webservice/bans"}, {"PUT", "/api/webservice/users"},
		{"POST", "/api/ssl/certs"}, {"PUT", "/api/ssl/settings"},
		{"POST", "/api/tailscale/instances"}, {"PUT", "/api/tailscale/settings"},
		{"POST", "/api/netbird/instances"}, {"PUT", "/api/netbird/settings"},
		{"POST", "/api/easytier/instances"}, {"PUT", "/api/easytier/settings"},
		{"POST", "/api/frp/clients"}, {"PUT", "/api/frp/settings"},
		{"POST", "/api/cloudflared/tunnels"}, {"PUT", "/api/cloudflared/settings"},
		{"PUT", "/api/stun/settings"},
		{"PUT", "/api/webdav/shared-users"}, {"PUT", "/api/ftp/shared-users"}, {"PUT", "/api/smb/shared-users"},
		{"PUT", "/api/fileusers"},
		{"PUT", "/api/storage/settings"}, {"PUT", "/api/filebrowser/settings"},
		{"POST", "/api/docker/containers"}, {"PUT", "/api/docker/settings"},
		{"POST", "/api/webterminal/connections"}, {"POST", "/api/wol/devices"},
		{"POST", "/api/cron/tasks"}, {"PUT", "/api/notify/settings"},
		{"PUT", "/api/perf/settings"}, {"POST", "/api/nettools/probe"},
		{"DELETE", "/api/logs"},
	}
	for _, c := range writes {
		if code, body := doJSON(t, user, c.method, srv.URL+c.path, nil); code != 403 {
			t.Errorf("只读账户不得写 %s %s，实际 %d %s", c.method, c.path, code, body)
		}
	}

	// 遍历全部可授权权限域：任何模块的写请求都必须在 roleGuard 被拒绝，含定制构建与后续新增模块
	code, body := doJSON(t, admin, "GET", srv.URL+"/api/account/scopes", nil)
	if code != 200 {
		t.Fatalf("读取权限域失败 %d %s", code, body)
	}
	var domains []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &domains); err != nil {
		t.Fatal(err)
	}
	if len(domains) == 0 {
		t.Fatalf("权限域列表不应为空: %s", body)
	}
	// 测试构建只编译了部分模块，但功能模块与内置域都应出现在列表里
	seen := map[string]bool{}
	for _, d := range domains {
		seen[d.ID] = true
	}
	if !seen["portforward"] || !seen["logs"] {
		t.Fatalf("权限域应包含功能模块与内置域: %s", body)
	}
	for _, d := range domains {
		for _, method := range []string{"POST", "PUT", "DELETE"} {
			p := "/api/" + d.ID + "/__readonly_write_probe__"
			if code, body := doJSON(t, user, method, srv.URL+p, nil); code != 403 {
				t.Errorf("只读账户对权限域 %s 的 %s 写请求应返回 403，实际 %d %s", d.ID, method, code, body)
			}
		}
	}

	// 只读不等于不可用：被授权的模块仍可正常查看
	if code, body := doJSON(t, user, "GET", srv.URL+"/api/portforward/rules", nil); code != 200 {
		t.Errorf("只读账户应能查看已授权模块 %d %s", code, body)
	}
}

// 接口响应回传当前身份的角色与授权，前端据此与后端保持同源：
// 即使 /api/session 响应异常或被缓存，界面也会在下一次接口响应后按真实授权渲染。
func TestSessionScopeHeaders(t *testing.T) {
	_, srv, admin := loginApp(t)
	if code, body := doJSON(t, admin, "POST", srv.URL+"/api/account/users", map[string]any{
		"username": "headers", "password": "tide-Lamp-47-oak", "scopes": []string{"portforward:read"},
	}); code != 200 {
		t.Fatalf("创建只读账户失败 %d %s", code, body)
	}
	jar, _ := cookiejar.New(nil)
	user := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if code, body := doJSON(t, user, "POST", srv.URL+"/api/login", map[string]string{"username": "headers", "password": "tide-Lamp-47-oak"}); code != 200 {
		t.Fatalf("登录失败 %d %s", code, body)
	}

	resp, err := user.Get(srv.URL + "/api/session")
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Header.Get("X-Gately-Role"); got != "user" {
		t.Errorf("会话响应角色 = %q，期望 user", got)
	}
	if got := resp.Header.Get("X-Gately-Scopes"); got != "portforward:read" {
		t.Errorf("会话响应授权 = %q，期望 portforward:read", got)
	}
	_ = resp.Body.Close()

	// 被拒绝的写请求同样带回授权，前端据此把误判为可写的界面立即校正为只读
	req, _ := http.NewRequest("POST", srv.URL+"/api/portforward/rules", bytes.NewBufferString("{}"))
	req.Header.Set("Content-Type", "application/json")
	resp, err = user.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Errorf("只读账户写请求应返回 403，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Gately-Scopes"); got != "portforward:read" {
		t.Errorf("403 响应授权 = %q，期望仍带回 portforward:read", got)
	}
	_ = resp.Body.Close()

	resp, err = admin.Get(srv.URL + "/api/session")
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Header.Get("X-Gately-Role"); got != "admin" {
		t.Errorf("管理员响应角色 = %q，期望 admin", got)
	}
	if got := resp.Header.Get("X-Gately-Scopes"); got != "" {
		t.Errorf("管理员响应授权应为空，实际 %q", got)
	}
	_ = resp.Body.Close()
}
