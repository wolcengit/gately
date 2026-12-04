package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wangwanjie/gately/internal/apitoken"
	"github.com/wangwanjie/gately/internal/audit"
	"github.com/wangwanjie/gately/internal/auth"
	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/logbuf"
)

// roleGuard 限制普通账户：按账号授权（Scopes）判定接口需要的模块读写权限，
// 账号、令牌、备份、系统设置等不属于功能模块的接口一律拒绝（即使账户持有 "*" 授权也不能提权）。
// 管理员与 API 令牌（自带权限范围，上下文中没有角色）不受影响。
func (a *App) roleGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := auth.RoleFromContext(r.Context())
		// 把服务端判定的身份与模块授权随每个接口响应回传：前端据此与 roleGuard 保持同源。
		// 即使 /api/session 响应异常、被缓存或管理员刚调整授权，界面也会在下一次接口响应后
		// 按真实授权渲染，不会出现写按钮可点但请求必然被拒绝的情况。
		switch role {
		case auth.RoleAdmin:
			w.Header().Set("X-Gately-Role", role)
			w.Header().Set("X-Gately-Scopes", "")
		case auth.RoleUser:
			w.Header().Set("X-Gately-Role", role)
			w.Header().Set("X-Gately-Scopes", strings.Join(auth.UserScopesFromContext(r.Context()), ","))
		}
		if role == auth.RoleUser {
			need := apitoken.Required(r.Method, r.URL.Path)
			switch {
			case need == apitoken.Denied:
				httpx.Error(w, http.StatusForbidden, "普通账户不能访问该接口")
				return
			case need == apitoken.Any:
				// 会话信息与接口描述：任何已登录身份都可以读取
			case need == apitoken.DomainStatus+":"+apitoken.LevelRead:
				// 系统状态是管理界面的基础信息；模块列表由 handleStatus 按授权过滤后返回
			case !auth.MatchScopes(auth.UserScopesFromContext(r.Context()), need):
				httpx.Error(w, http.StatusForbidden, "账号未被授予此模块的权限")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type userRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Auth 为 ldap 时创建 xxx@yyyy 格式的 LDAP 验证账户（不需要本地密码）；空或 local 为本地密码账户
	Auth string `json:"auth"`
	// Scopes 为创建时就指定的模块授权；不传该字段时默认为全部模块只读
	Scopes []string `json:"scopes"`
}

// validUserScopes 校验账户授权：只接受当前构建中存在的权限域与合法的读写级别，
// 去重排序后返回，避免保存畸形权限导致越权或界面无法回显。
func (a *App) validUserScopes(scopes []string) ([]string, error) {
	domains := map[string]bool{}
	for _, d := range a.scopeDomains() {
		domains[d.ID] = true
	}
	// 未编译进来的模块仍是合法的权限域：定制构建换回完整版时授权可继续使用
	for _, m := range a.opts.Absent {
		domains[m.ID] = true
	}
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		one := strings.TrimSpace(raw)
		if !apitoken.ValidScope(one, domains) {
			return nil, fmt.Errorf("无效的权限 %q", one)
		}
		if !slices.Contains(out, one) {
			out = append(out, one)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (a *App) handleUserList(w http.ResponseWriter, r *http.Request) {
	httpx.OK(w, a.auth.Users())
}

func (a *App) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	var req userRequest
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	// 不传 scopes 时沿用 AddUser 的默认授权（全部模块只读），兼容旧版客户端
	var granted [][]string
	if req.Scopes != nil {
		scopes, err := a.validUserScopes(req.Scopes)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "%v", err)
			return
		}
		granted = append(granted, scopes)
	}
	// LDAP 账户除验证方式外与普通账户一致：同样的角色、授权与账号上限，只是不设置本地密码
	switch req.Auth {
	case "", auth.AuthLocal:
		if err := a.auth.AddUser(req.Username, req.Password, granted...); err != nil {
			httpx.Error(w, http.StatusBadRequest, "%v", err)
			return
		}
		a.sysLogs.Add(logbuf.LevelInfo, "auth", fmt.Sprintf("已创建普通账户 %s", req.Username))
	case auth.AuthLDAP:
		if err := a.auth.AddLDAPUser(req.Username, granted...); err != nil {
			httpx.Error(w, http.StatusBadRequest, "%v", err)
			return
		}
		a.sysLogs.Add(logbuf.LevelInfo, "auth", fmt.Sprintf("已创建 LDAP 普通账户 %s", req.Username))
	default:
		httpx.Error(w, http.StatusBadRequest, "无效的认证方式 %q", req.Auth)
		return
	}
	httpx.OK(w, a.auth.Users())
}

func (a *App) handleUserPassword(w http.ResponseWriter, r *http.Request) {
	var req userRequest
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	name := r.PathValue("name")
	if err := a.auth.SetUserPassword(name, req.Password); err != nil {
		a.userError(w, err)
		return
	}
	a.sysLogs.Add(logbuf.LevelInfo, "auth", fmt.Sprintf("已重置账号 %s 的密码", name))
	httpx.OK(w, map[string]bool{"ok": true})
}

// handleUserScopes 调整普通账户的模块授权。授权保存在账号中，校验令牌时每次重新读取，
// 因此改动对该账户已登录的会话立即生效。
func (a *App) handleUserScopes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scopes []string `json:"scopes"`
	}
	if err := httpx.ReadJSON(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	scopes, err := a.validUserScopes(req.Scopes)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "%v", err)
		return
	}
	name := r.PathValue("name")
	if err := a.auth.SetUserScopes(name, scopes); err != nil {
		a.userError(w, err)
		return
	}
	detail := fmt.Sprintf("已修改账户 %s 的模块授权: %s", name, strings.Join(scopes, ", "))
	a.audit.Record(audit.Entry{Actor: auth.UserFromContext(r.Context()), IP: httpx.ClientIP(r), Via: audit.Via(r),
		Category: audit.CategoryChange, Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Detail: detail})
	a.sysLogs.Add(logbuf.LevelInfo, "auth", detail)
	httpx.OK(w, a.auth.Users())
}

// handleAccountScopes 列出可授予普通账户的权限域（与 API 令牌共用一套定义）。
func (a *App) handleAccountScopes(w http.ResponseWriter, r *http.Request) {
	httpx.OK(w, a.scopeDomains())
}

func (a *App) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := a.auth.DeleteUser(name); err != nil {
		a.userError(w, err)
		return
	}
	a.sysLogs.Add(logbuf.LevelWarn, "auth", fmt.Sprintf("已删除账号 %s", name))
	httpx.OK(w, a.auth.Users())
}

func (a *App) userError(w http.ResponseWriter, err error) {
	if errors.Is(err, auth.ErrUserNotFound) {
		httpx.Error(w, http.StatusNotFound, "%v", err)
		return
	}
	httpx.Error(w, http.StatusBadRequest, "%v", err)
}

// resetPollInterval 是运行中的实例检查命令行重置请求的间隔。
const resetPollInterval = 2 * time.Second

// watchAccountReset 定期检查命令行（gately reset-password / reset-totp）提交的重置请求，
// 运行中的实例无需重启即可生效。
func (a *App) watchAccountReset(ctx context.Context) {
	t := time.NewTicker(resetPollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if auth.ResetPending(a.opts.ConfigDir) {
				a.applyAccountReset()
			}
			// 命令行 gately rollback 提交的回滚请求
			if RollbackRequestPending(a.opts.ConfigDir) {
				a.applyRollbackRequest()
			}
		}
	}
}

// applyAccountReset 应用配置目录中的重置请求，并记入系统日志与审计日志。
func (a *App) applyAccountReset() {
	req, err := auth.TakeResetRequest(a.opts.ConfigDir)
	if err != nil {
		a.sysLogs.Add(logbuf.LevelError, "auth", "读取账号重置请求失败: "+err.Error())
		return
	}
	if req == nil {
		return
	}
	if err := a.auth.ApplyReset(*req); err != nil {
		a.sysLogs.Add(logbuf.LevelError, "auth", "应用账号重置请求失败: "+err.Error())
		return
	}
	var msg string
	switch {
	case req.PasswordHash != "" && req.DisableTOTP:
		msg = "已通过命令行重置管理员密码并关闭两步验证，所有已登录会话已失效"
	case req.PasswordHash != "":
		msg = "已通过命令行重置管理员密码，所有已登录会话已失效"
	default:
		msg = "已通过命令行关闭两步验证，所有已登录会话已失效"
	}
	a.sysLogs.Add(logbuf.LevelWarn, "auth", msg)
	a.audit.Record(audit.Entry{Actor: "cli", Category: audit.CategoryChange, Detail: msg})
}
