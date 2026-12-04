// 只读账户写请求的前端兜底拦截：node --test tests/
// 判定按请求 URL 所属权限域进行，与当前所在页面无关，确保总览等公开页面不会误拦已授权的写操作。
import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'vite'

const localesStub = {
  name: 'test-locales-stub',
  resolveId(id) {
    return id === 'virtual:gately-locales' ? '\0' + id : null
  },
  load(id) {
    return id === '\0virtual:gately-locales'
      ? 'export const builtLocales = []; export const messageLoaders = {}; export const elementLoaders = {}'
      : null
  },
}

let server
let nav
let guard

before(async () => {
  server = await createServer({
    configFile: false,
    logLevel: 'silent',
    plugins: [localesStub],
    server: { middlewareMode: true },
    appType: 'custom',
  })
  nav = await server.ssrLoadModule('/src/nav.ts')
  guard = await server.ssrLoadModule('/src/readonlyGuard.ts')
})

after(async () => {
  await server?.close()
})

function asUser(scopes, path = '/portforward') {
  nav.sessionRole.value = 'user'
  nav.sessionScopes.value = scopes
  nav.currentPath.value = path
}

test('管理员与未登录状态不受拦截', () => {
  nav.sessionRole.value = 'admin'
  nav.sessionScopes.value = []
  assert.equal(guard.readonlyBlocked('POST', '/api/ddns/tasks'), false)
  nav.sessionRole.value = ''
  assert.equal(guard.readonlyBlocked('PUT', '/api/ddns/settings'), false)
})

test('只读账户的模块写请求全部被拦截，读取不受影响', () => {
  asUser(['*:read'])
  for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
    assert.equal(guard.readonlyBlocked(method, '/api/portforward/rules'), true, `${method} 应被拦截`)
  }
  for (const method of ['GET', 'HEAD']) {
    assert.equal(guard.readonlyBlocked(method, '/api/portforward/rules'), false, `${method} 不应被拦截`)
  }
})

test('被授予模块写权限时只放行该模块', () => {
  asUser(['portforward:write'])
  assert.equal(guard.readonlyBlocked('POST', '/api/portforward/rules'), false)
  assert.equal(guard.readonlyBlocked('PUT', '/api/portforward/settings'), false)
  assert.equal(guard.readonlyBlocked('POST', '/api/ddns/tasks'), true)
  assert.equal(guard.readonlyBlocked('PUT', '/api/ssl/certs/x'), true)
})

test('全部写授权放行所有模块', () => {
  asUser(['*:write'])
  assert.equal(guard.readonlyBlocked('POST', '/api/ddns/tasks'), false)
  assert.equal(guard.readonlyBlocked('DELETE', '/api/docker/containers/x'), false)
  assert.equal(guard.readonlyBlocked('PUT', '/api/fileusers'), false)
})

test('账号自身操作始终放行，只读账户也能登录登出改密', () => {
  asUser(['*:read'])
  for (const path of [
    '/api/login', '/api/login/demo', '/api/login/passkey/finish',
    '/api/logout', '/api/account', '/api/account/ui-language',
    '/api/account/sessions/revoke',
  ]) {
    assert.equal(guard.readonlyBlocked('POST', path), false, `${path} 不应被拦截`)
    assert.equal(guard.readonlyBlocked('PUT', path), false, `${path} 不应被拦截`)
  }
})

test('查询参数、非接口路径与非模块域不影响判定', () => {
  asUser(['*:read'])
  assert.equal(guard.readonlyBlocked('PUT', '/api/ddns/tasks/x/enable?force=1'), true)
  assert.equal(guard.readonlyBlocked('POST', '/other/path'), false)
  assert.equal(guard.readonlyBlocked('DELETE', '/api/logs'), true)
  assert.equal(guard.readonlyBlocked('PUT', '/api/fileusers'), true)
  assert.equal(guard.readonlyBlocked('POST', '/api/system/restart'), true)
})

test('判定与当前页面无关：公开页面不会误拦已授权的写操作', () => {
  asUser(['ssl:write', 'webservice:write'], '/overview')
  assert.equal(nav.isReadonly.value, true, '总览页没有权限域，页面级 isReadonly 为真')
  assert.equal(guard.readonlyBlocked('POST', '/api/ssl/certs'), false, '但已授权模块的写请求应放行')
  assert.equal(guard.readonlyBlocked('POST', '/api/webservice/listeners'), false)
  assert.equal(guard.readonlyBlocked('POST', '/api/ddns/tasks'), true, '未授权模块仍被拦截')
})

test('接口响应回传的身份与授权会同步到会话状态', () => {
  nav.sessionRole.value = 'admin'
  nav.sessionScopes.value = []
  guard.syncSessionFromHeaders(
    new Response('{}', { headers: { 'X-Gately-Role': 'user', 'X-Gately-Scopes': 'portforward:read, ddns:write' } }),
  )
  assert.equal(nav.sessionRole.value, 'user')
  assert.deepEqual(nav.sessionScopes.value, ['portforward:read', 'ddns:write'])
  assert.equal(guard.readonlyBlocked('POST', '/api/portforward/rules'), true, '同步后只读模块的写请求应立即被拦截')
  assert.equal(guard.readonlyBlocked('POST', '/api/ddns/tasks'), false, '已授权写权限的模块仍放行')

  // 管理员响应会纠正误判，授权清空
  guard.syncSessionFromHeaders(new Response('{}', { headers: { 'X-Gately-Role': 'admin', 'X-Gately-Scopes': '' } }))
  assert.equal(nav.sessionRole.value, 'admin')
  assert.deepEqual(nav.sessionScopes.value, [])

  // 缺少响应头或角色非法时保持现状，避免被注入的头部污染
  guard.syncSessionFromHeaders(new Response('{}', { headers: { 'X-Gately-Role': 'stranger' } }))
  guard.syncSessionFromHeaders(new Response('{}'))
  assert.equal(nav.sessionRole.value, 'admin')
  assert.deepEqual(nav.sessionScopes.value, [])
})
