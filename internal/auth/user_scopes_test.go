package auth

import (
	"context"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// MatchScopes 是普通账户授权与 API 令牌共用的判定规则：写权限包含读权限，
// "*" 与 "*:read" 分别覆盖全部读写与全部读，逗号分隔的多个权限须全部具备。
func TestMatchScopes(t *testing.T) {
	cases := []struct {
		name   string
		scopes []string
		need   string
		want   bool
	}{
		{"未授权任何模块", nil, "portforward:read", false},
		{"全部读写", []string{"*"}, "docker:write", true},
		{"全部只读：可读", []string{"*:read"}, "docker:read", true},
		{"全部只读：不可写", []string{"*:read"}, "docker:write", false},
		{"单模块只读：本模块可读", []string{"portforward:read"}, "portforward:read", true},
		{"单模块只读：其他模块不可读", []string{"portforward:read"}, "ddns:read", false},
		{"单模块写包含读", []string{"portforward:write"}, "portforward:read", true},
		{"单模块写可写", []string{"portforward:write"}, "portforward:write", true},
		{"单模块写不能写其他模块", []string{"portforward:write"}, "ddns:write", false},
		{"多权限须全部具备：满足", []string{"wol:write", "webterminal:read"}, "wol:write,webterminal:read", true},
		{"多权限须全部具备：缺一", []string{"wol:write"}, "wol:write,webterminal:read", false},
		{"通配符模块读", []string{"*:read"}, "wol:read,webterminal:read", true},
		{"写权限满足组合中的读", []string{"wol:write"}, "wol:read,wol:write", true},
		{"畸形授权被忽略", []string{"portforward", ":read"}, "portforward:read", false},
	}
	for _, c := range cases {
		if got := MatchScopes(c.scopes, c.need); got != c.want {
			t.Errorf("%s: MatchScopes(%v, %q) = %v，期望 %v", c.name, c.scopes, c.need, got, c.want)
		}
	}
}

// 普通账户的授权写入上下文后，Allowed 按授权判定字段级可见性；
// 未注入授权但角色仍是旧值 readonly 的调用路径保持兼容。
func TestAllowedWithUserScopes(t *testing.T) {
	bg := context.Background()
	user := WithUserScopes(context.WithValue(bg, roleKey{}, RoleUser), []string{"portforward:read"})
	cases := []struct {
		ctx  context.Context
		need string
		want bool
	}{
		{user, "portforward:read", true},
		{user, "portforward:write", false},
		{user, "ddns:read", false},
		{WithUserScopes(bg, []string{"*"}), "ddns:write", true},
		{WithScopeCheck(bg, func(string) bool { return false }), "portforward:read", false},
		{context.WithValue(bg, roleKey{}, RoleReadonly), "docker:read", true},
		{context.WithValue(bg, roleKey{}, RoleReadonly), "docker:write", false},
		{context.WithValue(bg, roleKey{}, RoleAdmin), "docker:write", true},
	}
	for _, c := range cases {
		if got := Allowed(c.ctx, c.need); got != c.want {
			t.Errorf("Allowed(%q) = %v，期望 %v", c.need, got, c.want)
		}
	}
	if got := UserScopesFromContext(user); !reflect.DeepEqual(got, []string{"portforward:read"}) {
		t.Fatalf("上下文中的授权应可取回: %v", got)
	}
	if got := UserScopesFromContext(bg); got != nil {
		t.Fatalf("管理员与令牌不应带有账户授权: %v", got)
	}
}

func testManagerWithUser(t *testing.T, u User) (*Manager, string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("tide-Lamp-47-oak"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(Account{
		Username: "admin", PasswordHash: string(hash), SessionSecret: "test-session-secret",
		TokenTTLHours: 72, Users: []User{u},
	}, func(Account) error { return nil })
	return m, string(hash)
}

// 升级前的只读账号（role=readonly、没有 scopes 字段）自动变成普通账户 + 全部模块只读，
// 升级前已签发的旧令牌仍然有效；管理员调整授权后，已登录会话立即按新授权判定。
func TestLegacyReadonlyUserAndScopeUpdate(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("tide-Lamp-47-oak"), bcrypt.MinCost)
	m, _ := testManagerWithUser(t, User{Username: "legacy", PasswordHash: string(hash), Role: RoleReadonly})
	viewerHash := m.acc.Users[0].PasswordHash

	views := m.Users()
	if len(views) != 1 || views[0].Role != RoleUser || !reflect.DeepEqual(views[0].Scopes, []string{"*:read"}) {
		t.Fatalf("旧只读账号应显示为普通账户 + 全部模块只读: %+v", views)
	}

	// 新登录：角色归一化为 user
	tok, _, err := m.Login("127.0.0.1", "legacy", "tide-Lamp-47-oak")
	if err != nil {
		t.Fatal(err)
	}
	id, ok := m.Identify(tok)
	if !ok || id.Role != RoleUser || !reflect.DeepEqual(id.Scopes, []string{"*:read"}) {
		t.Fatalf("旧账号登录后的身份异常: %+v %v", id, ok)
	}

	// 升级前签发的令牌（payload 中 role=readonly）继续可用，且归一化后按只读授权判定
	old := m.sign(m.acc, time.Now().Add(time.Hour), "legacy", RoleReadonly, viewerHash)
	id2, ok := m.Identify(old)
	if !ok || id2.Role != RoleUser || !reflect.DeepEqual(id2.Scopes, []string{"*:read"}) {
		t.Fatalf("旧令牌应继续有效: %+v %v", id2, ok)
	}

	// 管理员改为单模块写权限：无需重新登录，旧令牌立刻按新授权判定
	if err := m.SetUserScopes("legacy", []string{"portforward:write"}); err != nil {
		t.Fatal(err)
	}
	id3, ok := m.Identify(old)
	if !ok || id3.Role != RoleUser || !reflect.DeepEqual(id3.Scopes, []string{"portforward:write"}) {
		t.Fatalf("授权改动应立即生效: %+v %v", id3, ok)
	}
	if !MatchScopes(id3.Scopes, "portforward:read") || MatchScopes(id3.Scopes, "ddns:read") {
		t.Fatal("新授权应按模块生效")
	}
	// 归一化后即使用空授权，也不能再被解释成“全部模块只读”
	if err := m.SetUserScopes("legacy", nil); err != nil {
		t.Fatal(err)
	}
	id4, ok := m.Identify(old)
	if !ok || len(id4.Scopes) != 0 {
		t.Fatalf("撤销全部授权后不应再有任何权限: %+v %v", id4, ok)
	}
	if err := m.SetUserScopes("missing", []string{"*:read"}); err != ErrUserNotFound {
		t.Fatalf("不存在的账号应返回 ErrUserNotFound，实际 %v", err)
	}
}

// 新建账号默认与旧只读账号一致；显式传空切片表示不授权任何模块。
func TestAddUserDefaultAndEmptyScopes(t *testing.T) {
	var saved Account
	m := NewManager(Account{Username: "admin", SessionSecret: "secret"}, func(a Account) error {
		saved = a
		return nil
	})
	if err := m.AddUser("viewer", "tide-Lamp-47-oak"); err != nil {
		t.Fatal(err)
	}
	if err := m.AddUser("restricted", "tide-Lamp-47-oak", []string{}); err != nil {
		t.Fatal(err)
	}
	views := m.Users()
	if len(views) != 2 || views[0].Role != RoleUser || !reflect.DeepEqual(views[0].Scopes, []string{"*:read"}) {
		t.Fatalf("默认授权应为全部模块只读: %+v", views)
	}
	if len(views[1].Scopes) != 0 || MatchScopes(userScopes(saved.Users[1]), "portforward:read") {
		t.Fatalf("显式空授权不应能读取模块: %+v", views[1])
	}
	// 持久化时也写入空切片而不是 nil，避免重新加载后按旧账号解释
	if saved.Users[1].Scopes == nil {
		t.Fatal("空授权应保存为空切片，与旧账号的 nil 区分")
	}
}
