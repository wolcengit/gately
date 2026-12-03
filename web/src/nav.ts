// 侧边栏导航与模块元信息：Layout 与总览页共用，保证图标与名称一致。
import { computed, ref, type Component } from 'vue'
import { t } from './i18n'
import { firstTab, hubOf, hubTabs } from './navRoutes'
import {
  Activity,
  ArrowLeftRight,
  Bird,
  BookOpen,
  Bell,
  Cable,
  CalendarClock,
  ClipboardList,
  Cloud,
  Container,
  FolderOpen,
  FolderSync,
  FolderTree,
  Gauge,
  HardDrive,
  Globe,
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  Network,
  Power,
  Radar,
  ScrollText,
  Server,
  Settings,
  ShieldBan,
  ShieldCheck,
  ShieldHalf,
  Split,
  SquareTerminal,
  UserCog,
  UsersRound,
  Waypoints,
  Workflow,
  Footprints,
  LayoutGrid,
  ListChecks,
  PackageOpen,
  Stethoscope,
} from 'lucide-vue-next'

export interface NavItem {
  path: string
  // 文案键名（nav.json），渲染处用 t() 翻译
  titleKey: string
  icon: Component
  // 对应后端模块 ID（/api/status 中的 modules[].id）
  moduleId?: string
  // 不属于单个模块、由多个模块共用的页面：其中任一模块开启时显示
  anyModule?: string[]
  // 总览页卡片上的一句话说明
  descKey?: string
  // 只有管理员可用的页面（接口全部需要管理员权限），普通账户不显示也不能进入
  adminOnly?: boolean
  // 不属于功能模块、但按内置权限域鉴权的页面（如系统日志对应 logs）；普通账户按该域的授权显示
  scopeId?: string
  // 不属于任何权限域、任何已登录身份都可访问的页面（总览、关于、API 文档）。
  // 普通账户只显示被授权的页面与显式标注的公开页面；新增页面若不标权限域或本字段就自动隐藏，
  // 避免依赖管理员专属接口的页面显示出来却只能得到 403。
  publicPage?: boolean
  // 作为标签显示在哪个汇总页里（汇总页路径，见 navRoutes.ts）；标签页不单独出现在侧边栏，
  // 路径与汇总页相同的标签（如 Web 服务的「站点」）兼作侧边栏入口
  hub?: string
  // 汇总页标签上的短名称键名，默认用 titleKey
  tabKey?: string
  // 汇总页的侧边栏入口：本身没有内容，打开时落到第一个可见标签；全部标签都不可见时隐藏
  hubRoot?: boolean
  // 不在侧边栏显示的页面（从设置页、用户菜单或全局搜索进入）
  hidden?: boolean
}

export interface NavGroup {
  // 分组标题键名，空串表示无标题
  titleKey: string
  items: NavItem[]
}

// navGroups 列出全部页面（含汇总页里的标签与不在侧边栏显示的页面），按侧边栏分组与顺序排列；
// 设置页的功能模块列表、日志来源等也按这里的分组与顺序展示
export const navGroups: NavGroup[] = [
  {
    titleKey: '',
    items: [{ path: '/overview', titleKey: 'nav.items.overview.title', icon: LayoutDashboard, publicPage: true }],
  },
  {
    titleKey: 'nav.groups.network',
    items: [
      { path: '/portforward', titleKey: 'nav.items.portforward.title', icon: ArrowLeftRight, moduleId: 'portforward', descKey: 'nav.items.portforward.desc' },
      { path: '/protoroute', titleKey: 'nav.items.protoroute.title', icon: Split, moduleId: 'protoroute', descKey: 'nav.items.protoroute.desc' },
      { path: '/ddns', titleKey: 'nav.items.ddns.title', icon: Globe, moduleId: 'ddns', descKey: 'nav.items.ddns.desc' },
    ],
  },
  {
    titleKey: 'nav.groups.security',
    items: [
      { path: '/guard', titleKey: 'nav.items.guard.title', icon: ShieldBan, moduleId: 'guard', descKey: 'nav.items.guard.desc' },
      { path: '/knock', titleKey: 'nav.items.knock.title', icon: KeyRound, moduleId: 'knock', descKey: 'nav.items.knock.desc' },
      { path: '/waf', titleKey: 'nav.items.waf.title', icon: ShieldHalf, moduleId: 'waf', descKey: 'nav.items.waf.desc' },
    ],
  },
  {
    titleKey: 'nav.groups.web',
    items: [
      { path: '/web', titleKey: 'nav.items.web.title', icon: Server, moduleId: 'webservice', descKey: 'nav.items.web.desc', hub: '/web', tabKey: 'nav.tabs.webSites' },
      { path: '/web/topology', titleKey: 'nav.items.webtopology.title', icon: Workflow, anyModule: ['webservice'], hub: '/web' },
      { path: '/web/visitors', titleKey: 'nav.items.webvisitors.title', icon: Footprints, anyModule: ['webservice'], hub: '/web' },
      { path: '/web/panels', titleKey: 'nav.items.webpanels.title', icon: LayoutGrid, anyModule: ['webservice'], hub: '/web' },
      { path: '/ssl', titleKey: 'nav.items.ssl.title', icon: ShieldCheck, moduleId: 'ssl', descKey: 'nav.items.ssl.desc' },
      { path: '/webusers', titleKey: 'nav.items.webusers.title', icon: UserCog, anyModule: ['webservice'] },
    ],
  },
  {
    titleKey: 'nav.groups.tunnel',
    items: [
      { path: '/mesh', titleKey: 'nav.items.mesh.title', icon: Network, hubRoot: true },
      { path: '/mesh/tailscale', titleKey: 'nav.items.tailscale.title', icon: Network, moduleId: 'tailscale', descKey: 'nav.items.tailscale.desc', hub: '/mesh' },
      { path: '/mesh/netbird', titleKey: 'nav.items.netbird.title', icon: Bird, moduleId: 'netbird', descKey: 'nav.items.netbird.desc', hub: '/mesh' },
      { path: '/mesh/easytier', titleKey: 'nav.items.easytier.title', icon: Cable, moduleId: 'easytier', descKey: 'nav.items.easytier.desc', hub: '/mesh' },
      { path: '/frp', titleKey: 'nav.items.frp.title', icon: Waypoints, moduleId: 'frp', descKey: 'nav.items.frp.desc' },
      { path: '/cloudflared', titleKey: 'nav.items.cloudflared.title', icon: Cloud, moduleId: 'cloudflared', descKey: 'nav.items.cloudflared.desc' },
      { path: '/stun', titleKey: 'nav.items.stun.title', icon: Radar, moduleId: 'stun', descKey: 'nav.items.stun.desc' },
    ],
  },
  {
    titleKey: 'nav.groups.storage',
    items: [
      { path: '/files', titleKey: 'nav.items.files.title', icon: FolderSync, hubRoot: true },
      { path: '/files/webdav', titleKey: 'nav.items.webdav.title', icon: FolderSync, moduleId: 'webdav', descKey: 'nav.items.webdav.desc', hub: '/files', tabKey: 'nav.tabs.webdav' },
      { path: '/files/ftp', titleKey: 'nav.items.ftp.title', icon: Server, moduleId: 'ftp', descKey: 'nav.items.ftp.desc', hub: '/files', tabKey: 'nav.tabs.ftp' },
      { path: '/files/smb', titleKey: 'nav.items.smb.title', icon: FolderTree, moduleId: 'smb', descKey: 'nav.items.smb.desc', hub: '/files', tabKey: 'nav.tabs.smb' },
      { path: '/files/users', titleKey: 'nav.items.fileusers.title', icon: UsersRound, anyModule: ['webdav', 'ftp', 'smb'], hub: '/files', tabKey: 'nav.tabs.fileusers' },
      { path: '/storage', titleKey: 'nav.items.storage.title', icon: HardDrive, moduleId: 'storage', descKey: 'nav.items.storage.desc' },
      { path: '/filebrowser', titleKey: 'nav.items.filebrowser.title', icon: FolderOpen, moduleId: 'filebrowser', descKey: 'nav.items.filebrowser.desc' },
    ],
  },
  {
    // 主机管理：操作其他机器与容器（进容器、SSH 登录主机、远程开关机）
    titleKey: 'nav.groups.host',
    items: [
      { path: '/docker', titleKey: 'nav.items.docker.title', icon: Container, moduleId: 'docker', descKey: 'nav.items.docker.desc' },
      { path: '/terminal', titleKey: 'nav.items.terminal.title', icon: SquareTerminal, moduleId: 'webterminal', descKey: 'nav.items.terminal.desc' },
      { path: '/wol', titleKey: 'nav.items.wol.title', icon: Power, moduleId: 'wol', descKey: 'nav.items.wol.desc' },
    ],
  },
  {
    // 自动化：Gately 按时间或事件主动做事（计划任务的失败通知、各模块告警都经通知中心推送）
    titleKey: 'nav.groups.automation',
    items: [
      { path: '/cron', titleKey: 'nav.items.cron.title', icon: CalendarClock, moduleId: 'cron', descKey: 'nav.items.cron.desc' },
      { path: '/notify', titleKey: 'nav.items.notify.title', icon: Bell, moduleId: 'notify', descKey: 'nav.items.notify.desc' },
    ],
  },
  {
    // 监控与诊断：出问题时查看发生了什么、哪里坏了
    titleKey: 'nav.groups.monitor',
    items: [
      { path: '/perf', titleKey: 'nav.items.perf.title', icon: Gauge, moduleId: 'perf', descKey: 'nav.items.perf.desc' },
      { path: '/logs', titleKey: 'nav.items.logsHub.title', icon: ScrollText, hubRoot: true },
      { path: '/logs/system', titleKey: 'nav.items.logs.title', icon: ScrollText, scopeId: 'logs', hub: '/logs' },
      { path: '/logs/audit', titleKey: 'nav.items.audit.title', icon: ClipboardList, adminOnly: true, hub: '/logs' },
      { path: '/logs/history', titleKey: 'nav.items.history.title', icon: History, adminOnly: true, hub: '/logs' },
      { path: '/diagnostics', titleKey: 'nav.items.diagnostics.title', icon: Stethoscope, hubRoot: true },
      { path: '/diagnostics/nettools', titleKey: 'nav.items.nettools.title', icon: Activity, moduleId: 'nettools', descKey: 'nav.items.nettools.desc', hub: '/diagnostics' },
      { path: '/diagnostics/selfcheck', titleKey: 'nav.items.selfcheck.title', icon: ListChecks, adminOnly: true, hub: '/diagnostics' },
      // 诊断包原在设置页（仅管理员），接口包含配置结构，保持仅管理员可见
      { path: '/diagnostics/bundle', titleKey: 'nav.items.diagBundle.title', icon: PackageOpen, adminOnly: true, hub: '/diagnostics' },
    ],
  },
  {
    titleKey: 'nav.groups.system',
    items: [
      { path: '/settings', titleKey: 'nav.items.settings.title', icon: Settings, adminOnly: true },
      { path: '/api-tokens', titleKey: 'nav.items.apiTokens.title', icon: KeyRound, adminOnly: true, hidden: true },
      { path: '/api-docs', titleKey: 'nav.items.apiDocs.title', icon: BookOpen, hidden: true, publicPage: true },
      { path: '/about', titleKey: 'nav.items.about.title', icon: Info, publicPage: true },
    ],
  },
]

export const navItems: NavItem[] = navGroups.flatMap((g) => g.items)

// 本次启动中已关闭的功能模块 ID（来自 /api/session，重启后才会变化），对应的导航与页面全部隐藏
export const disabledModules = ref<string[]>([])

// 定制构建中没有编译进来的功能模块 ID（来自 /api/session），与已关闭的模块一样隐藏
export const absentModules = ref<string[]>([])

// 当前登录身份的角色（来自 /api/session）：'' 表示尚未读取，'admin' 或 'user'
export const sessionRole = ref('')

// 普通账户被授权的模块权限（来自 /api/session，格式与 API 令牌相同）；管理员为空数组
export const sessionScopes = ref<string[]>([])

// 当前页面路径：写操作是否可用取决于当前页面所属模块的授权，由路由切换时更新
export const currentPath = ref('')

// scopeLevel 返回身份对某个权限域的级别：管理员或角色未读取时视为可写，
// 普通账户按授权判定，写权限包含读权限。与后端 auth.MatchScopes 规则一致。
export type ScopeLevel = 'none' | 'read' | 'write'
export function scopeLevel(id: string): ScopeLevel {
  if (sessionRole.value !== 'user') {
    return 'write'
  }
  let level: ScopeLevel = 'none'
  for (const raw of sessionScopes.value) {
    const s = raw.trim()
    if (s === '*' || s === '*:write') {
      return 'write'
    }
    if (s === '*:read') {
      if (level === 'none') {
        level = 'read'
      }
      continue
    }
    const idx = s.lastIndexOf(':')
    if (idx <= 0 || s.slice(0, idx) !== id) {
      continue
    }
    if (s.slice(idx + 1) === 'write') {
      return 'write'
    }
    if (s.slice(idx + 1) === 'read' && level === 'none') {
      level = 'read'
    }
  }
  return level
}

// scopeIdsOf 返回页面鉴权所依据的权限域：功能模块的 ID、多模块共用页面的全部模块，或内置域。
function scopeIdsOf(i: NavItem): string[] {
  if (i.moduleId) {
    return [i.moduleId]
  }
  if (i.anyModule?.length) {
    return i.anyModule
  }
  if (i.scopeId) {
    return [i.scopeId]
  }
  return []
}

// isReadonly 表示当前页面的写操作是否可用。管理员始终可写；普通账户只有当前页面
// 涉及的全部权限域都具备写权限时才能管理（多模块共用页面与后端的多权限要求一致），
// 只有一个模块或只有读权限时隐藏写按钮。各页面沿用这个判断，无需逐个改。
// 会话角色尚未读取或不是已知的管理员/普通账户时一律按只读处理：此时前端无法确认身份，
// 若放行写按钮，用户点击后只会收到后端按 Cookie 真实身份返回的「无权限」，按钮可点却必然失败。
export const isReadonly = computed(() => {
  if (sessionRole.value === 'admin') {
    return false
  }
  if (sessionRole.value !== 'user') {
    return true
  }
  const item = navByPath(currentPath.value)
  const ids = item ? scopeIdsOf(item) : []
  if (!ids.length) {
    return true
  }
  return ids.some((id) => scopeLevel(id) !== 'write')
})

// moduleReadonly 直接按权限域判定写操作是否可用，不依赖当前路由路径：
// 供明确归属某个模块的页面使用，避免会话或路由状态尚未就绪时误判为可写。
// 读 `sessionRole` / `sessionScopes` 的响应式值由调用方的渲染或计算属性追踪。
export function moduleReadonly(...ids: string[]): boolean {
  if (sessionRole.value === 'admin') {
    return false
  }
  if (sessionRole.value !== 'user') {
    return true
  }
  return !ids.length || ids.some((id) => scopeLevel(id) !== 'write')
}

// moduleBuilt 判断模块是否编译进来（不论是否开启）。
export function moduleBuilt(id: string): boolean {
  return !absentModules.value.includes(id)
}

// moduleEnabled 判断模块是否编译进来且已开启；不属于任何模块的页面视为开启。
export function moduleEnabled(id?: string): boolean {
  return !id || (!disabledModules.value.includes(id) && !absentModules.value.includes(id))
}

// hubTabItems 返回汇总页的全部标签（不论是否可见），顺序与 navRoutes.ts 的 hubTabs 一致。
export function hubTabItems(hub: string): NavItem[] {
  return (hubTabs[hub] ?? []).map((p) => navItems.find((i) => i.path === p)).filter((i): i is NavItem => !!i)
}

// itemEnabled 判断页面是否可用：所属模块开启、普通账户对该模块至少具备读权限；
// 管理员页面只对管理员显示，无权限域且未公开标注的页面也不显示，汇总页入口只要有一个标签可用就显示。
export function itemEnabled(i: NavItem): boolean {
  if (i.adminOnly && sessionRole.value === 'user') {
    return false
  }
  if (i.hubRoot) {
    return hubTabItems(i.path).some(itemEnabled)
  }
  const ids = scopeIdsOf(i)
  if (sessionRole.value === 'user') {
    // 普通账户看不到未授权模块的页面
    if (ids.length && !ids.some((id) => moduleEnabled(id) && scopeLevel(id) !== 'none')) {
      return false
    }
    // 不属于任何权限域的页面默认隐藏：系统自检等只依赖管理员专属接口，显示出来只会得到 403。
    // 总览、关于、API 文档等显式标注 publicPage 的页面除外。
    if (!ids.length && !i.publicPage) {
      return false
    }
  }
  if (i.anyModule) {
    return i.anyModule.some((id) => moduleEnabled(id))
  }
  return moduleEnabled(i.moduleId)
}

// inSidebar 判断页面是否作为侧边栏入口：汇总页里的标签与隐藏页面不单独显示，路径与汇总页相同的标签除外
function inSidebar(i: NavItem): boolean {
  if (i.hidden) {
    return false
  }
  return !i.hub || i.hub === i.path
}

// visibleNavGroups 为侧边栏显示的分组：只含侧边栏入口，去掉已关闭模块后的空分组一并隐藏。
export const visibleNavGroups = computed(() =>
  navGroups.map((g) => ({ ...g, items: g.items.filter((i) => inSidebar(i) && itemEnabled(i)) })).filter((g) => g.items.length > 0),
)

// pathEnabled 判断路由是否可以进入：所属模块开启，且普通账户只能进入被授权的页面。
export function pathEnabled(path: string): boolean {
  const item = navByPath(path)
  return !item || itemEnabled(item)
}

// fallbackPath 返回不能进入 path 时的去处：汇总页里还有可见标签时落到第一个可见标签，否则回到总览
export function fallbackPath(path: string): string {
  const hub = hubOf(path)
  return (hub && firstTab(hub, pathEnabled)) || '/overview'
}

// navByModule 按模块 ID 查找导航项。
export function navByModule(id: string): NavItem | undefined {
  return navItems.find((i) => i.moduleId === id)
}

// groupOfItem 返回页面所在的导航分组
function groupOfItem(item: NavItem): NavGroup | undefined {
  return navGroups.find((g) => g.items.includes(item))
}

// groupByPath 返回路由所在的导航分组名称（已翻译）。
export function groupByPath(path: string): string {
  const item = navByPath(path)
  const g = item && groupOfItem(item)
  return g && g.titleKey ? t(g.titleKey) : ''
}

// navByPath 按路由路径查找导航项：先精确匹配，再取最长的前缀匹配（如 /web/topology 不会落到 /web）。
export function navByPath(path: string): NavItem | undefined {
  const exact = navItems.find((i) => i.path === path)
  if (exact) {
    return exact
  }
  let best: NavItem | undefined
  for (const i of navItems) {
    if (path.startsWith(i.path + '/') && (!best || i.path.length > best.path.length)) {
      best = i
    }
  }
  return best
}
