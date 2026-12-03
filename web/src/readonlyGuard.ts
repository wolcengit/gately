// 只读账户的写请求防护：与后端 roleGuard 共用同一套会话授权判定。
import { scopeLevel, sessionRole } from './nav'

// 账号自身操作不属于模块写：登录、登出、修改自己的密码与界面语言、会话管理始终放行，
// 否则普通账户即使只有只读授权也会无法退出登录或保存个人偏好。
const nonModuleWritePaths = ['/api/login', '/api/logout', '/api/account']

// readonlyBlocked 判断普通账户发出的模块写请求是否超出授权。后端 roleGuard 已按 apitoken.Required
// 拒绝这类请求，这里在前端提前拦截作为兜底：个别页面漏隐藏写按钮、旧事件残留、子组件（快捷建站、
// 防护名单、容器操作等）或后续新增页面都不会产生一次必然失败的写请求。判定依据是请求 URL 所属
// 权限域而非当前页面，因此总览等公开页面不会误拦已授权的写操作，被授予 <模块>:write 的账户始终放行。
export function readonlyBlocked(method: string, url: string): boolean {
  if (sessionRole.value !== 'user' || method === 'GET' || method === 'HEAD') {
    return false
  }
  const path = url.split('?')[0]
  if (!path.startsWith('/api/') || nonModuleWritePaths.some((p) => path === p || path.startsWith(p + '/'))) {
    return false
  }
  const mod = path.slice('/api/'.length).split('/')[0]
  return !!mod && scopeLevel(mod) !== 'write'
}
