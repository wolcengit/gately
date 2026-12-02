package auth

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/wangwanjie/gately/internal/crud"
	"golang.org/x/crypto/bcrypt"
)

func TestLDAPConfigNormalizeAndValidate(t *testing.T) {
	c := LDAPConfig{}
	c.Normalize()
	if c.URL != DefaultLDAPURL || c.UserFilter != DefaultLDAPFilter || c.TimeoutSeconds != DefaultLDAPTimeout {
		t.Fatalf("默认值未补齐: %+v", c)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("未启用时默认配置应合法: %v", err)
	}

	cases := []struct {
		name string
		cfg  LDAPConfig
		bad  bool
	}{
		{"合法 LDAPS", LDAPConfig{Enable: true, URL: "ldaps://dc.example.com:636", BaseDN: "dc=example,dc=com"}, false},
		{"合法 StartTLS", LDAPConfig{Enable: true, URL: "ldap://dc.example.com", StartTLS: true, BaseDN: "dc=example,dc=com"}, false},
		{"缺少 scheme", LDAPConfig{Enable: true, URL: "dc.example.com", BaseDN: "x"}, true},
		{"非法端口", LDAPConfig{URL: "ldap://host:abc"}, true},
		{"LDAPS 自动忽略 StartTLS", LDAPConfig{URL: "ldaps://host", StartTLS: true}, false},
		{"启用但缺 BaseDN", LDAPConfig{Enable: true, URL: "ldap://host"}, true},
		{"过滤器缺占位符", LDAPConfig{URL: "ldap://host", UserFilter: "(uid=alice)"}, true},
		{"过滤器括号不匹配", LDAPConfig{URL: "ldap://host", UserFilter: "(&(uid={user})"}, true},
		{"服务账号只填 DN", LDAPConfig{URL: "ldap://host", BindDN: "cn=admin"}, true},
		{"CA 不是 PEM", LDAPConfig{URL: "ldap://host", CACert: "not a cert"}, true},
		{"服务账号完整", LDAPConfig{Enable: true, URL: "ldap://host", BaseDN: "dc=x", BindDN: "cn=admin", BindPassword: "pw"}, false},
	}
	for _, c := range cases {
		if err := c.cfg.Validate(); (err != nil) != c.bad {
			t.Errorf("%s: Validate() = %v，期望 bad=%v", c.name, err, c.bad)
		}
	}
}

// 过滤器占位符按 RFC 4515 转义，用户名中的 LDAP 元字符不能改变过滤器结构。
func TestLDAPFilterForEscaping(t *testing.T) {
	cfg := LDAPConfig{UserFilter: "(&(objectClass=user)(uid={user})(mail={username}))"}
	got := cfg.FilterFor("alice*)(uid=admin@example.com")
	if strings.Contains(got, "alice*)") || strings.Contains(got, "(uid=admin") {
		t.Fatalf("过滤器值未转义: %s", got)
	}
	if _, err := ldap.CompileFilter(got); err != nil {
		t.Fatalf("转义后的过滤器应仍可编译: %v (%s)", err, got)
	}
	if got := (LDAPConfig{UserFilter: "(userPrincipalName={username})"}).FilterFor("a@example.com"); got != "(userPrincipalName=a@example.com)" {
		t.Fatalf("默认过滤器异常: %s", got)
	}
	if got := (LDAPConfig{UserFilter: "(uid={user})(dc={domain})"}).FilterFor("a@example.com"); got != "(uid=a)(dc=example.com)" {
		t.Fatalf("占位符替换异常: %s", got)
	}
}

func TestLDAPDomainMatchAndGuards(t *testing.T) {
	cfg := LDAPConfig{Enable: true, Domain: "example.com"}
	if !cfg.DomainMatch("a@example.com") || cfg.DomainMatch("a@other.com") || cfg.DomainMatch("plain") {
		t.Fatal("域后缀判定异常")
	}
	if (LDAPConfig{Enable: true}).DomainMatch("plain") != true {
		t.Fatal("未配置域时不应限制用户名")
	}
	// 无需真实服务器即可覆盖的前置分支
	for _, c := range []struct {
		name     string
		cfg      LDAPConfig
		user     string
		password string
	}{
		{"未启用", LDAPConfig{}, "a@example.com", "pw"},
		{"域不匹配", cfg, "a@other.com", "pw"},
		{"空密码", cfg, "a@example.com", ""},
	} {
		ok, err := authenticateLDAP(c.cfg, c.user, c.password)
		if ok || err != nil {
			t.Errorf("%s: 应直接拒绝且无服务错误，实际 ok=%v err=%v", c.name, ok, err)
		}
	}
	// 连接失败归类为服务不可用（不是凭据错误），便于登录流程不把它计入失败次数
	ok, err := authenticateLDAP(LDAPConfig{Enable: true, URL: "ldap://127.0.0.1:1", BaseDN: "dc=x", TimeoutSeconds: 1}, "a@example.com", "pw")
	if ok || !errors.Is(err, errLDAPUnavailable) {
		t.Fatalf("连接失败应返回服务不可用: ok=%v err=%v", ok, err)
	}
}

func TestLDAPConfigMaskKeepSecret(t *testing.T) {
	cfg := LDAPConfig{BindPassword: "s3cret"}
	if got := cfg.Masked().BindPassword; got != crud.SecretMask {
		t.Fatalf("输出应脱敏: %q", got)
	}
	if got := cfg.Secret(); got != "s3cret" {
		t.Fatalf("明文接口应返回原值: %q", got)
	}
	masked := cfg.Masked()
	masked.KeepSecret("s3cret")
	if masked.BindPassword != "s3cret" {
		t.Fatalf("占位符应还原为已保存的明文: %q", masked.BindPassword)
	}
}

func newLDAPTestManager(t *testing.T, cfg LDAPConfig) (*Manager, *Account) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("admin-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	var saved Account
	m := NewManager(Account{
		Username: "admin", PasswordHash: string(hash), SessionSecret: "test-session-secret", TokenTTLHours: 72,
	}, func(a Account) error {
		saved = a
		return nil
	})
	m.SetLDAP(cfg)
	return m, &saved
}

// LDAP 账户除验证方式外与普通账户一致：同一角色、同一套授权、同一会话校验；
// 本地账户不受影响，LDAP 账户不能重置密码，删除后重建同名账户旧令牌失效。
func TestLDAPUserLifecycle(t *testing.T) {
	cfg := LDAPConfig{Enable: true, URL: "ldaps://dc.example.com:636", BaseDN: "dc=example,dc=com"}
	m, saved := newLDAPTestManager(t, cfg)
	verified := 0
	m.SetLDAPVerifierForTesting(func(c LDAPConfig, user, password string) (bool, error) {
		verified++
		if c.BaseDN != cfg.BaseDN || c.URL != cfg.URL {
			t.Errorf("验证函数收到的配置异常: %+v", c)
		}
		return user == "alice@example.com" && password == "ldap-secret", nil
	})

	if !m.LDAPEnabled() {
		t.Fatal("LDAP 应已启用")
	}
	if err := m.AddLDAPUser("alice@example.com", []string{"portforward:read"}); err != nil {
		t.Fatal(err)
	}
	views := m.Users()
	if len(views) != 1 || views[0].Auth != AuthLDAP || views[0].Role != RoleUser ||
		!reflect.DeepEqual(views[0].Scopes, []string{"portforward:read"}) {
		t.Fatalf("LDAP 账户列表信息异常: %+v", views)
	}
	if saved.Users[0].PasswordHash == "" || saved.Users[0].Auth != AuthLDAP {
		t.Fatal("LDAP 账户应持久化令牌版本占位值与认证方式")
	}

	// 正确凭据：拿到与普通账户完全一样的身份与授权
	tok, _, err := m.Login("127.0.0.1", "alice@example.com", "ldap-secret")
	if err != nil {
		t.Fatal(err)
	}
	id, ok := m.Identify(tok)
	if !ok || id.Role != RoleUser || !reflect.DeepEqual(id.Scopes, []string{"portforward:read"}) {
		t.Fatalf("LDAP 登录后的身份异常: %+v %v", id, ok)
	}
	// 错误密码、未知用户、LDAP 未启用时都不能登录
	if _, _, err := m.Login("127.0.0.1", "alice@example.com", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("LDAP 密码错误应返回统一凭据错误: %v", err)
	}
	if _, _, err := m.Login("127.0.0.1", "nobody@example.com", "ldap-secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("不存在的账户应返回统一凭据错误: %v", err)
	}
	// 本地账户仍走 bcrypt
	if err := m.AddUser("bob", "tide-Lamp-47-oak"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Login("127.0.0.1", "bob", "tide-Lamp-47-oak"); err != nil {
		t.Fatalf("本地账户登录不应受 LDAP 影响: %v", err)
	}
	if _, _, err := m.Login("127.0.0.1", "bob", "ldap-secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("本地账户不能用 LDAP 密码登录: %v", err)
	}
	// 目录服务故障：返回服务不可用，且连续多次也不触发登录限流
	m.SetLDAPVerifierForTesting(func(LDAPConfig, string, string) (bool, error) {
		return false, errLDAPUnavailable
	})
	for i := 0; i < 6; i++ {
		if _, _, err := m.Login("127.0.0.1", "alice@example.com", "ldap-secret"); !errors.Is(err, errLDAPUnavailable) {
			t.Fatalf("第 %d 次故障未返回服务不可用: %v", i, err)
		}
	}
	m.SetLDAPVerifierForTesting(func(_ LDAPConfig, user, password string) (bool, error) {
		return user == "alice@example.com" && password == "ldap-secret", nil
	})
	if _, _, err := m.Login("127.0.0.1", "alice@example.com", "ldap-secret"); err != nil {
		t.Fatalf("服务故障不应把来源 IP 锁住: %v", err)
	}
	// 关闭 LDAP 后该账户不能回退到本地密码
	m.SetLDAP(LDAPConfig{Enable: false})
	if _, _, err := m.Login("127.0.0.1", "alice@example.com", "ldap-secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("关闭 LDAP 后 LDAP 账户应无法登录: %v", err)
	}
	m.SetLDAP(cfg)
	m.SetLDAPVerifierForTesting(func(LDAPConfig, string, string) (bool, error) { return true, nil })
	if verified == 0 {
		t.Fatal("验证函数应被调用")
	}
}

func TestLDAPAddUserGuards(t *testing.T) {
	m, saved := newLDAPTestManager(t, LDAPConfig{Enable: true, URL: "ldap://dc.example.com", BaseDN: "dc=x", Domain: "example.com"})
	for _, name := range []string{"alice", "a@", "@b.com", "a@b@c.com", "", "a b@example.com", strings.Repeat("a", 65) + "@example.com"} {
		if err := m.AddLDAPUser(name); err == nil {
			t.Errorf("非法 LDAP 用户名 %q 应被拒绝", name)
		}
	}
	if err := m.AddLDAPUser("alice@other.com"); err == nil {
		t.Error("域后缀不匹配应被拒绝")
	}
	if err := m.AddLDAPUser("alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.AddLDAPUser("alice@example.com"); err == nil {
		t.Error("重名账户应被拒绝")
	}
	if err := m.SetUserPassword("alice@example.com", "tide-Lamp-47-oak"); err == nil || !strings.Contains(err.Error(), "LDAP") {
		t.Fatalf("LDAP 账户不应能重置本地密码: %v", err)
	}
	// 删除后重建同名账户：随机令牌版本使旧令牌不会复活
	m.SetLDAPVerifierForTesting(func(LDAPConfig, string, string) (bool, error) { return true, nil })
	tok, _, err := m.Login("127.0.0.1", "alice@example.com", "anything")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteUser("alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.AddLDAPUser("alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Identify(tok); ok {
		t.Fatal("重建同名 LDAP 账户后旧令牌应失效")
	}
	if len(saved.Users) != 1 || saved.Users[0].PasswordHash == "" {
		t.Fatal("账号文件应只保留重建后的账户")
	}
}
