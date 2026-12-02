// 模块授权矩阵：把后端 scopes 数组与界面上的「无 / 查看 / 管理」三态互相转换。
// 普通账户授权与 API 令牌权限共用这套规则；服务端在 auth.MatchScopes / apitoken.Match 做最终判定。
import { computed, reactive, ref, type Ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { ScopeDomain } from '../api'
import { absentModules } from '../nav'

export type ScopeLevel = 'none' | 'read' | 'write'

const rank: Record<ScopeLevel, number> = { none: 0, read: 1, write: 2 }

// maxLevel 返回某个权限域能达到的最高级别（只读域最多只能查看）。
export function maxLevel(d: ScopeDomain): ScopeLevel {
  return d.readOnly ? 'read' : 'write'
}

export function useScopeMatrix(domains: Ref<ScopeDomain[]>) {
  const { t } = useI18n()
  const levels = reactive<Record<string, ScopeLevel>>({})
  // 定制构建里没有编译进来的模块：编辑时矩阵不显示，保存时把原有权限原样并回，避免丢失
  const keptScopes = ref<string[]>([])
  const origWildcards = ref<string[]>([])

  function higher(a: ScopeLevel, b: ScopeLevel): ScopeLevel {
    return rank[a] >= rank[b] ? a : b
  }

  // groups 把功能模块与系统内置域分成两组，与 API 令牌页面的矩阵一致
  const groups = computed(() => {
    const mods = domains.value.filter((d) => !d.builtin)
    const sys = domains.value.filter((d) => d.builtin)
    const out: { title: string; items: ScopeDomain[] }[] = []
    if (mods.length) {
      out.push({ title: t('apiTokens.groupModules'), items: mods })
    }
    if (sys.length) {
      out.push({ title: t('apiTokens.groupSystem'), items: sys })
    }
    return out
  })

  const grantedCount = computed(() => domains.value.filter((d) => (levels[d.id] ?? 'none') !== 'none').length)
  const execGranted = computed(() => domains.value.filter((d) => d.canExec && levels[d.id] === 'write').map((d) => d.title))
  const filesGranted = computed(() => domains.value.filter((d) => d.canFiles && levels[d.id] === 'write').map((d) => d.title))

  // applyPreset 一键设置全部权限域：只读时跳过只有写权限的域
  function applyPreset(p: 'read' | 'write' | 'none') {
    for (const d of domains.value) {
      if (p === 'none') {
        levels[d.id] = 'none'
      } else if (p === 'read') {
        levels[d.id] = d.writeOnly ? 'none' : 'read'
      } else {
        levels[d.id] = maxLevel(d)
      }
    }
  }

  // fromScopes 把后端 scopes 还原为矩阵，识别 `*`、`*:read`、`*:write` 通配，
  // 并记住原本就存在的通配权限与不属于当前构建的模块权限
  function fromScopes(scopes: string[]) {
    applyPreset('none')
    keptScopes.value = []
    origWildcards.value = []
    for (const raw of scopes ?? []) {
      const s = raw.trim()
      if (s.startsWith('*')) {
        origWildcards.value.push(s)
      }
      if (s === '*' || s === '*:write') {
        for (const d of domains.value) {
          levels[d.id] = higher(levels[d.id], maxLevel(d))
        }
        continue
      }
      if (s === '*:read') {
        for (const d of domains.value) {
          if (!d.writeOnly) {
            levels[d.id] = higher(levels[d.id], 'read')
          }
        }
        continue
      }
      const idx = s.lastIndexOf(':')
      const id = idx > 0 ? s.slice(0, idx) : s
      const mode = idx > 0 ? s.slice(idx + 1) : 'write'
      const d = domains.value.find((x) => x.id === id)
      if (!d) {
        keptScopes.value.push(s)
        continue
      }
      // 写权限包含读权限；对只读域的 write 按 read 处理
      const lv: ScopeLevel = mode === 'read' ? 'read' : maxLevel(d)
      levels[d.id] = higher(levels[d.id], lv)
    }
  }

  // toScopes 把矩阵转换为 scopes：全部读写用 ["*"]，全部只读用 ["*:read"]，其余逐项列出。
  // 定制构建中只在原本就是通配时继续保存为通配，避免换回完整版后悄悄获得未显示模块的权限。
  function toScopes(): string[] {
    const ds = domains.value
    if (!ds.length) {
      return [...keptScopes.value]
    }
    const partial = absentModules.value.length > 0
    const wildOK = (w: string) => !partial || origWildcards.value.includes(w) || (w === '*' && origWildcards.value.includes('*:write'))
    if (ds.every((d) => levels[d.id] === maxLevel(d)) && wildOK('*')) {
      return ['*']
    }
    if (ds.every((d) => (d.writeOnly ? levels[d.id] === 'none' : levels[d.id] === 'read')) && wildOK('*:read')) {
      return ['*:read']
    }
    const out: string[] = [...keptScopes.value]
    for (const d of ds) {
      const lv = levels[d.id]
      if (lv === 'read') {
        out.push(`${d.id}:read`)
      } else if (lv === 'write') {
        out.push(`${d.id}:write`)
      }
    }
    return out
  }

  return { levels, groups, grantedCount, execGranted, filesGranted, applyPreset, fromScopes, toScopes, maxLevel }
}
