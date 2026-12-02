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
