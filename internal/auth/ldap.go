package auth

// LDAP 验证：管理员在「设置 → 账号与安全」中配置目录服务，之后可创建 xxx@yyyy 格式的普通账户。
// 这类账户除了登录时改用 LDAP 校验，角色、模块授权、会话、审计与普通账户完全一致。
// 协议实现使用 go-ldap/ldap/v3（simple bind + 服务账号搜索用户 DN + 用户 DN bind），
// 不自己编解码 BER，避免与 AD / OpenLDAP 等服务器的兼容性问题。

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/wangwanjie/gately/internal/crud"
)

// 附加账号的认证方式。空字符串与 AuthLocal 都表示本地密码（bcrypt）。
const (
	AuthLocal = "local"
	AuthLDAP  = "ldap"
)

const (
	DefaultLDAPURL     = "ldap://127.0.0.1:389"
	DefaultLDAPFilter  = "(userPrincipalName={username})"
	DefaultLDAPTimeout = 5
)

// LDAPConfig 是管理界面的 LDAP 配置，保存在 settings.json 中。
type LDAPConfig struct {
	// Enable 为 true 时 xxx@yyyy 账户使用 LDAP 验证；关闭时这些账户无法登录（不会回退到本地密码）
	Enable bool `json:"enable"`
	// URL 为 ldap://host:389 或 ldaps://host:636（含端口时可省略，默认 389 / 636）
	URL string `json:"url"`
	// StartTLS 在 ldap:// 连接上协商 StartTLS；ldaps:// 已经是 TLS，不能再开启
	StartTLS bool `json:"startTLS"`
	// SkipVerify 跳过 TLS 证书校验，仅用于内网自签证书环境
	SkipVerify bool `json:"skipVerify"`
	// CACert 为自定义 CA 证书（PEM），用于校验自签的 LDAPS / StartTLS 证书
	CACert string `json:"caCert"`
	// BindDN / BindPassword 为搜索用户 DN 的服务账号；留空表示匿名绑定（多数 AD 不允许匿名搜索）
	BindDN       string `json:"bindDN"`
	BindPassword string `json:"bindPassword"`
	// BaseDN 为用户搜索的根，例如 dc=example,dc=com
	BaseDN string `json:"baseDN"`
	// UserFilter 为用户过滤器模板，可用 {username}（完整 xxx@yyyy）、{user}（@ 前）与 {domain}（@ 后）占位符；
	// 默认按 AD 的 userPrincipalName 查找，OpenLDAP 可改为 (uid={user}) 或 (mail={username})
	UserFilter string `json:"userFilter"`
	// TimeoutSeconds 为连接、搜索与绑定的超时，默认 5 秒，范围 1~60
	TimeoutSeconds int `json:"timeoutSeconds"`
	// Domain 为允许登录的 xxx@yyyy 后缀，留空表示不限制；用于一台 Gately 只接管的某个域
	Domain string `json:"domain"`
}

// Normalize 补齐默认值并清理空白。BindPassword 不在此处处理（可能是脱敏占位符）。
func (c *LDAPConfig) Normalize() {
	c.URL = strings.TrimSpace(c.URL)
	if c.URL == "" {
		c.URL = DefaultLDAPURL
	}
	if strings.HasPrefix(strings.ToLower(c.URL), "ldaps://") {
		c.StartTLS = false
	}
	c.CACert = strings.TrimSpace(c.CACert)
	c.BindDN = strings.TrimSpace(c.BindDN)
	c.BaseDN = strings.TrimSpace(c.BaseDN)
	if c.UserFilter = strings.TrimSpace(c.UserFilter); c.UserFilter == "" {
		c.UserFilter = DefaultLDAPFilter
	}
	if c.TimeoutSeconds <= 0 || c.TimeoutSeconds > 60 {
		c.TimeoutSeconds = DefaultLDAPTimeout
	}
	c.Domain = strings.TrimPrefix(strings.TrimSpace(c.Domain), "@")
}

// Validate 校验配置。启用时要求能定位用户；未启用时也校验格式，避免保存坏配置。
func (c *LDAPConfig) Validate() error {
	c.Normalize()
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" {
		return errors.New("LDAP 地址需为 ldap://host:389 或 ldaps://host:636")
	}
	if _, _, err := net.SplitHostPort(u.Host); err == nil {
		// 端口合法；由 go-ldap 的 DialURL 校验取值范围
	} else if u.Port() != "" {
		return errors.New("LDAP 地址端口格式错误")
	}
	if c.CACert != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CACert)) {
		return errors.New("CA 证书不是有效的 PEM 格式")
	}
	if (c.BindDN == "") != (c.BindPassword == "") {
		return errors.New("服务账号 DN 与密码需同时填写")
	}
	if !strings.Contains(c.UserFilter, "{username}") && !strings.Contains(c.UserFilter, "{user}") {
		return errors.New("用户过滤器需包含 {username} 或 {user} 占位符")
	}
	// 用占位值编译一次，提前发现括号不匹配等语法错误
	if _, err := ldap.CompileFilter(c.FilterFor("probe@example.com")); err != nil {
		return fmt.Errorf("用户过滤器无效: %w", err)
	}
	if !c.Enable {
		return nil
	}
	if c.BaseDN == "" {
		return errors.New("启用 LDAP 验证需要填写 Base DN")
	}
	return nil
}

// FilterFor 按用户名生成过滤器；占位符值按 RFC 4515 转义，防止 LDAP 过滤器注入。
func (c LDAPConfig) FilterFor(username string) string {
	user, domain, _ := strings.Cut(username, "@")
	f := c.UserFilter
	f = strings.ReplaceAll(f, "{username}", ldap.EscapeFilter(username))
	f = strings.ReplaceAll(f, "{user}", ldap.EscapeFilter(user))
	f = strings.ReplaceAll(f, "{domain}", ldap.EscapeFilter(domain))
	return f
}

// DomainMatch 判断用户名是否属于配置的域；未配置域时任意 xxx@yyyy 都可尝试。
func (c LDAPConfig) DomainMatch(username string) bool {
	if c.Domain == "" {
		return true
	}
	_, domain, ok := strings.Cut(username, "@")
	return ok && strings.EqualFold(domain, c.Domain)
}

// Masked 返回 BindPassword 脱敏后的副本，用于 API 输出。
func (c LDAPConfig) Masked() LDAPConfig {
	c.BindPassword = crud.Mask(c.BindPassword)
	return c
}

// Secret 返回 BindPassword 明文，供管理界面「显示密码」使用。
func (c LDAPConfig) Secret() string {
	return c.BindPassword
}

// KeepSecret 在保存表单时把脱敏占位符还原为已保存的明文。
func (c *LDAPConfig) KeepSecret(old string) {
	crud.KeepSecret(old, &c.BindPassword)
}

func (c LDAPConfig) tlsConfig(serverName string) (*tls.Config, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if c.CACert != "" && !roots.AppendCertsFromPEM([]byte(c.CACert)) {
		return nil, errors.New("CA 证书无效")
	}
	return &tls.Config{
		ServerName: serverName,
		RootCAs:    roots,
		// 仅当管理员显式勾选「跳过证书校验」时关闭校验（内网自签证书）
		InsecureSkipVerify: c.SkipVerify, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}, nil
}

// errLDAPUnavailable 表示目录服务本身不可用（连接失败、服务账号绑定失败、搜索失败）。
// 与「用户名或密码错误」区分：前者不应计入登录失败次数，否则 LDAP 故障会放大成登录限流。
var errLDAPUnavailable = errors.New("LDAP 目录服务暂时不可用，请稍后重试或联系管理员")

// authenticateLDAP 校验一组凭据：先用服务账号（或匿名）搜索用户 DN，再用该 DN 与用户密码绑定。
// 返回 (false, nil) 表示凭据不对，(false, err) 表示服务故障，(true, nil) 表示验证通过。
func authenticateLDAP(cfg LDAPConfig, username, password string) (bool, error) {
	if !cfg.Enable || !cfg.DomainMatch(username) || password == "" {
		// 空密码必须拒绝：部分目录服务器把空密码的 simple bind 当作匿名绑定并成功返回
		return false, nil
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return false, errLDAPUnavailable
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	host := u.Hostname()
	tlsCfg, err := cfg.tlsConfig(host)
	if err != nil {
		return false, errLDAPUnavailable
	}
	var conn *ldap.Conn
	if u.Scheme == "ldaps" {
		conn, err = ldap.DialURL(cfg.URL, ldap.DialWithDialer(&net.Dialer{Timeout: timeout}), ldap.DialWithTLSConfig(tlsCfg))
	} else {
		conn, err = ldap.DialURL(cfg.URL, ldap.DialWithDialer(&net.Dialer{Timeout: timeout}))
		if err == nil && cfg.StartTLS {
			err = conn.StartTLS(tlsCfg)
		}
	}
	if err != nil {
		return false, errLDAPUnavailable
	}
	defer conn.Close()
	conn.SetTimeout(timeout)

	// 定位用户：服务账号或匿名绑定后按过滤器搜索，只取第一条的 DN
	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return false, errLDAPUnavailable
	}
	req := ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1,
		cfg.TimeoutSeconds, false, cfg.FilterFor(username), []string{"1.1"}, nil)
	res, err := conn.Search(req)
	if err != nil {
		return false, errLDAPUnavailable
	}
	if len(res.Entries) == 0 {
		return false, nil
	}
	if err := conn.Bind(res.Entries[0].DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return false, nil
		}
		return false, errLDAPUnavailable
	}
	return true, nil
}
