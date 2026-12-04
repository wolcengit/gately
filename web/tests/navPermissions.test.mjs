// 普通账户的导航可见性：依赖管理员专属接口的页面不能显示出来却只能得到 403。node --test tests/
import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'vite'

// nav.ts 经 i18n 引用构建期的虚拟语言模块；SSR 加载时给一个空实现即可，导航逻辑不依赖文案内容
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

before(async () => {
  server = await createServer({
    configFile: false,
    logLevel: 'silent',
    plugins: [localesStub],
    server: { middlewareMode: true },
    appType: 'custom',
  })
  nav = await server.ssrLoadModule('/src/nav.ts')
})

after(async () => {
  await server?.close()
})

function asUser(scopes) {
  nav.sessionRole.value = 'user'
  nav.sessionScopes.value = scopes
  nav.disabledModules.value = []
  nav.absentModules.value = []
}

const item = (path) => nav.navByPath(path)

test('普通账户未授权诊断模块时不显示诊断入口与系统自检', () => {
  asUser(['ddns:read'])
  assert.equal(nav.itemEnabled(item('/diagnostics')), false, '诊断汇总页入口应隐藏')
  assert.equal(nav.itemEnabled(item('/diagnostics/selfcheck')), false, '系统自检应隐藏')
  assert.equal(nav.pathEnabled('/diagnostics/selfcheck'), false, '直接输入地址也不能进入')
  assert.equal(nav.pathEnabled('/diagnostics'), false)
  assert.equal(nav.itemEnabled(item('/diagnostics/bundle')), false)
  assert.equal(
    nav.visibleNavGroups.value.some((g) => g.items.some((i) => i.path === '/diagnostics')),
    false,
    '侧边栏不应出现诊断入口',
  )
})

test('普通账户只看到公开页面与被授权的模块', () => {
  asUser(['ddns:read'])
  assert.equal(nav.itemEnabled(item('/overview')), true)
  assert.equal(nav.itemEnabled(item('/about')), true)
  assert.equal(nav.itemEnabled(item('/api-docs')), true)
  assert.equal(nav.itemEnabled(item('/ddns')), true)
  assert.equal(nav.itemEnabled(item('/portforward')), false)
})

test('授权网络诊断时显示诊断入口，但自检与诊断包仍隐藏', () => {
  asUser(['nettools:read'])
  assert.equal(nav.itemEnabled(item('/diagnostics')), true)
  assert.equal(nav.itemEnabled(item('/diagnostics/nettools')), true)
  assert.equal(nav.itemEnabled(item('/diagnostics/selfcheck')), false)
  assert.equal(nav.itemEnabled(item('/diagnostics/bundle')), false)
})

test('旧只读账号（全部模块只读）不会看到系统自检', () => {
  asUser(['*:read'])
  assert.equal(nav.itemEnabled(item('/diagnostics')), true)
  assert.equal(nav.itemEnabled(item('/diagnostics/selfcheck')), false)
})

test('管理员仍可进入全部页面', () => {
  nav.sessionRole.value = 'admin'
  nav.sessionScopes.value = []
  assert.equal(nav.itemEnabled(item('/diagnostics')), true)
  assert.equal(nav.itemEnabled(item('/diagnostics/selfcheck')), true)
  assert.equal(nav.itemEnabled(item('/diagnostics/bundle')), true)
  assert.equal(nav.itemEnabled(item('/settings')), true)
})

test('每个导航项都标注了权限归属，避免新增页面默认显示', () => {
  const src = readFileSync(new URL('../src/nav.ts', import.meta.url), 'utf8')
  const items = [...src.matchAll(/\{ path: '(\/[^']*)'([^}]*)\}/g)]
  assert.ok(items.length > 30)
  for (const [, path, rest] of items) {
    assert.match(rest, /moduleId|anyModule|scopeId|adminOnly|hubRoot|publicPage/, `${path} 缺少权限归属标注`)
  }
})

test('管理员专属的按钮不对普通账户显示', () => {
  const overview = readFileSync(new URL('../src/views/Overview.vue', import.meta.url), 'utf8')
  const quickSite = readFileSync(new URL('../src/components/QuickSite.vue', import.meta.url), 'utf8')
  assert.match(overview, /v-if="sessionRole === 'admin'"[^>]*@click="selfCheck\?\.open\(\)"/)
  assert.match(quickSite, /v-if="sessionRole === 'admin'"[^>]*@click="probe"/)
})

// 普通账户可见的模块页面：页面自身发出写请求时必须接入 isReadonly；
// 写操作全部在子组件里的纯壳页面（如 Docker、WebTopologyPage）由子组件接入。
test('所有普通账户可见的模块页面都已接入只读控制', () => {
  const pages = [
    'DDNS', 'STUN', 'Frp', 'Cloudflared', 'Web', 'WebTopologyPage', 'WebVisitors', 'WebPanels',
    'Tailscale', 'NetBird', 'EasyTier', 'WebDAV', 'FTP', 'SMB', 'FileServiceUsers', 'Logs',
    'NetTools', 'SSL', 'WebUsers', 'PortForward', 'ProtoRoute', 'WAF', 'Guard', 'Knock', 'WOL',
    'Terminal', 'Docker', 'Storage', 'FileBrowser', 'Cron', 'Notify', 'Perf',
  ]
  const missing = []
  for (const name of pages) {
    const src = readFileSync(new URL(`../src/views/${name}.vue`, import.meta.url), 'utf8')
    if (/\bapi\.(post|put|del)\s*\(/.test(src) && !src.includes('isReadonly')) {
      missing.push(name)
    }
  }
  assert.deepEqual(missing, [], `以下页面自身有写调用但未接入只读控制: ${missing.join(', ')}`)
})

test('通用保存栏在只读账户下不显示保存与撤销入口', () => {
  const src = readFileSync(new URL('../src/components/SaveBar.vue', import.meta.url), 'utf8')
  assert.match(src, /import \{ isReadonly \} from '\.\.\/nav'/)
  assert.match(src, /<div v-if="!isReadonly" class="sb-ops">/)
})

test('会话角色未就绪或异常时按只读处理，不显示可点却必然失败的写按钮', () => {
  nav.sessionScopes.value = ['portforward:read']
  nav.currentPath.value = '/portforward'
  for (const role of ['', 'readonly', 'unknown']) {
    nav.sessionRole.value = role
    assert.equal(nav.isReadonly.value, true, `${role || '(空)'} 角色应保守按只读处理`)
    assert.equal(nav.moduleReadonly('portforward'), true)
  }
  nav.sessionRole.value = 'admin'
  assert.equal(nav.isReadonly.value, false)
  assert.equal(nav.moduleReadonly('portforward'), false)
})

test('moduleReadonly 直接按模块授权判定，不依赖当前路由', () => {
  nav.sessionRole.value = 'user'
  nav.currentPath.value = '/overview'
  nav.sessionScopes.value = ['portforward:read']
  assert.equal(nav.moduleReadonly('portforward'), true)
  assert.equal(nav.moduleReadonly('ddns'), true)
  nav.sessionScopes.value = ['portforward:write']
  assert.equal(nav.moduleReadonly('portforward'), false)
  assert.equal(nav.moduleReadonly('ddns'), true)
})

test('端口转发只读账户不显示任何写操作入口', () => {
  const src = readFileSync(new URL('../src/views/PortForward.vue', import.meta.url), 'utf8')
  assert.match(src, /import \{ isReadonly, moduleReadonly, sessionRole, sessionScopes \} from '\.\.\/nav'/)
  assert.match(src, /const readonlyView = computed\(\(\) => isReadonly\.value \|\| moduleReadonly\('portforward'\)\)/)
  assert.match(src, /const canWrite = computed\(\(\) => !readonlyView\.value\)/)
  // 新增、编辑、复制、删除四个按钮在只读时完全不渲染，而不是置灰或隐藏单个按钮
  assert.match(src, /<el-button v-if="canWrite" type="primary" :icon="Plus" @click="openEditor\(\)"/)
  assert.match(src, /<template v-else-if="canWrite" #actions>/)
  assert.match(src, /<el-button text size="small" :icon="Pencil" @click="openEditor\(it\.item\)"/)
  assert.match(src, /<el-button text size="small" :icon="CopyPlus" @click="openEditor\(it\.item, true\)"/)
  assert.match(src, /<el-popconfirm :title="t\('portForward\.deleteConfirm'\)" @confirm="remove\(it\.item\)">/)
  // 不允许残留「可见但禁用」的兜底按钮或按 canWrite 切换 disabled 的写法
  assert.doesNotMatch(src, /:disabled="!canWrite"/, '只读按钮必须不渲染，不能只置灰')
  assert.doesNotMatch(src, /<el-button v-else[^>]*disabled/, '不能保留只读时的禁用删除按钮')
  // 其余写入口同样隐藏
  assert.match(src, /<ListTools v-if="canWrite"/)
  assert.match(src, /<el-button v-if="canWrite" :icon="SlidersHorizontal" @click="openSettings"/)
  assert.match(src, /<el-switch v-else-if="canWrite"/)
  assert.match(src, /<LogCard url="\/api\/portforward\/logs" :clearable="canWrite"/)
  assert.match(src, /<el-alert v-if="!canWrite"[^>]*common\.readonlyDenied/)
  assert.match(src, /async function save\(\) \{\s*if \(!canWrite\.value\) return/)
  assert.match(src, /async function remove\(row: RuleView\) \{\s*if \(!canWrite\.value\) return/)
  // 新增、编辑、复制、删除、启停与设置等写函数全部接入守卫，避免残留事件发出必然失败的请求
  const guards = [...src.matchAll(/if \(!canWrite\.value\) return/g)]
  assert.ok(guards.length >= 8, `写操作守卫数量不足: ${guards.length}`)
})

// 前端会话状态必须与后端 roleGuard 同源：异常响应不能默认管理员，
// 每个接口响应回传的授权都要即时校正，只读页面还要能看到实际读到的身份与授权。
test('会话状态与后端同源：异常响应保守处理、响应头持续校正', () => {
  const router = readFileSync(new URL('../src/router.ts', import.meta.url), 'utf8')
  const layout = readFileSync(new URL('../src/views/Layout.vue', import.meta.url), 'utf8')
  const api = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8')
  const guard = readFileSync(new URL('../src/readonlyGuard.ts', import.meta.url), 'utf8')
  const pf = readFileSync(new URL('../src/views/PortForward.vue', import.meta.url), 'utf8')
  assert.doesNotMatch(router, /\?\? 'admin'/, '会话响应缺字段时不能默认当成管理员')
  assert.doesNotMatch(layout, /\?\? 'admin'/, 'Layout 读取会话也不能默认当成管理员')
  assert.match(router, /cache: 'no-store'/, '/api/session 必须禁用缓存')
  assert.match(router, /s\.role === 'admin' \|\| s\.role === 'user' \? s\.role : ''/)
  assert.match(guard, /export function syncSessionFromHeaders/)
  const syncs = [...api.matchAll(/syncSessionFromHeaders\(resp\)/g)]
  assert.ok(syncs.length >= 2, 'request 与 getIfChanged 都要同步响应头')
  assert.match(router, /syncSessionFromHeaders\(resp\)/, '首次进入页面的会话请求也要同步响应头')
  assert.match(pf, /readonly-meta[^>]*>.*sessionRole.*sessionScopes/, '只读提示条应显示会话摘要')
})
