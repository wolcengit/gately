<template>
  <div id="sec-users" class="g-card">
    <div class="g-card-head">
      <div class="g-card-title"><UsersRound :size="16" />{{ t('users.title') }}</div>
      <span class="g-card-desc">{{ t('users.count', { count: list.length }) }}</span>
    </div>
    <div class="g-card-body">
      <p class="desc">{{ t('users.desc') }}</p>
      <el-table v-if="list.length" :data="list" size="small" class="gap">
        <el-table-column :label="t('users.username')" min-width="140">
          <template #default="{ row }">
            <span class="mono">{{ row.username }}</span>
            <el-tag v-if="row.auth === 'ldap'" size="small" effect="plain" class="ldap-tag">{{ t('ldap.accountTag') }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('users.role')" width="110">
          <template #default><el-tag size="small" effect="light">{{ t('users.user') }}</el-tag></template>
        </el-table-column>
        <el-table-column :label="t('users.scopes')" min-width="220">
          <template #default="{ row }"><ScopeTags :scopes="row.scopes ?? []" :titles="domainTitles" :limit="3" /></template>
        </el-table-column>
        <el-table-column :label="t('common.actions')" width="160" align="right">
          <template #default="{ row }">
            <el-tooltip :content="t('users.editScopes')" placement="top">
              <el-button text :icon="Pencil" :aria-label="t('users.editScopes')" @click="openScopes(row)" />
            </el-tooltip>
            <el-tooltip v-if="row.auth !== 'ldap'" :content="t('users.resetPassword')" placement="top">
              <el-button text :icon="KeyRound" :aria-label="t('users.resetPassword')" @click="resetPassword(row)" />
            </el-tooltip>
            <el-tooltip :content="t('common.delete')" placement="top">
              <el-button text type="danger" :icon="Trash2" :aria-label="t('common.delete')" @click="remove(row)" />
            </el-tooltip>
          </template>
        </el-table-column>
      </el-table>
      <el-button type="primary" plain :icon="Plus" @click="openAdd">{{ t('users.add') }}</el-button>
    </div>

    <!-- 新建账户与编辑授权共用一个对话框：矩阵只维护一份，授权格式与 API 令牌完全一致 -->
    <el-dialog
      v-model="dialog"
      :title="editingUser ? t('users.scopeTitle', { name: editingUser }) : t('users.addTitle')"
      width="720px"
      :fullscreen="isMobile"
      append-to-body
    >
      <el-form label-position="top" @submit.prevent="submit">
        <template v-if="!editingUser">
          <el-form-item :label="t('ldap.accountMethod')">
            <el-radio-group v-model="form.auth" size="small">
              <el-radio-button value="local">{{ t('ldap.accountLocal') }}</el-radio-button>
              <el-radio-button value="ldap" :disabled="!ldapEnabled">{{ t('ldap.accountLDAP') }}</el-radio-button>
            </el-radio-group>
            <div v-if="form.auth === 'ldap' && !ldapEnabled" class="form-help">{{ t('ldap.accountDisabledHint') }}</div>
          </el-form-item>
          <el-form-item :label="t('users.username')" required>
            <el-input v-model="form.username" autocomplete="off" :placeholder="form.auth === 'ldap' ? 'name@example.com' : ''" />
          </el-form-item>
          <el-form-item v-if="form.auth !== 'ldap'" :label="t('users.password')" required>
            <el-input v-model="form.password" type="password" show-password autocomplete="new-password" />
            <PasswordStrength :password="form.password" :username="form.username" />
          </el-form-item>
          <el-alert v-else type="info" :closable="false" show-icon class="ldap-hint">{{ t('ldap.accountCreateHint') }}</el-alert>
        </template>
        <el-form-item :label="t('users.scopes')" required>
          <div class="perm">
            <div class="perm-presets">
              <el-button size="small" @click="applyPreset('read')">{{ t('users.scopeAllRead') }}</el-button>
              <el-button size="small" @click="applyPreset('write')">{{ t('users.scopeAllWrite') }}</el-button>
              <el-button size="small" @click="applyPreset('none')">{{ t('common.clear') }}</el-button>
              <span class="perm-count">{{ t('apiTokens.granted', { granted: grantedCount, total: domains.length }) }}</span>
            </div>
            <div v-for="g in groups" :key="g.title" class="perm-group">
              <div class="perm-group-title">{{ g.title }}</div>
              <div v-for="d in g.items" :key="d.id" class="perm-row">
                <div class="perm-name">
                  <span>{{ d.title }}</span>
                  <span class="perm-id mono">{{ d.id }}</span>
                  <el-tooltip v-if="d.canExec" :content="t('apiTokens.execTip')" placement="top">
                    <el-tag size="small" type="warning" effect="light">{{ t('apiTokens.execTag') }}</el-tag>
                  </el-tooltip>
                  <el-tooltip v-if="d.canFiles" :content="t('apiTokens.filesTip')" placement="top">
                    <el-tag size="small" type="warning" effect="light">{{ t('apiTokens.filesTag') }}</el-tag>
                  </el-tooltip>
                </div>
                <el-radio-group v-model="levels[d.id]" size="small" class="perm-radio">
                  <el-radio-button value="none">{{ t('common.none') }}</el-radio-button>
                  <el-radio-button v-if="!d.writeOnly" value="read">{{ t('users.scopeRead') }}</el-radio-button>
                  <el-radio-button v-if="!d.readOnly" value="write">{{ d.writeOnly ? t('apiTokens.execute') : t('users.scopeWrite') }}</el-radio-button>
                </el-radio-group>
              </div>
            </div>
            <el-alert v-if="execGranted.length" type="warning" :closable="false" show-icon class="exec-warn">
              {{ t('users.scopeExecWarn', { modules: execGranted.join(t('apiTokens.listSep')) }) }}
            </el-alert>
            <el-alert v-if="filesGranted.length" type="warning" :closable="false" show-icon class="exec-warn">
              {{ t('users.scopeFilesWarn', { modules: filesGranted.join(t('apiTokens.listSep')) }) }}
            </el-alert>
            <div class="form-help">{{ t('users.scopeHelp') }}</div>
            <div v-if="!editingUser" class="form-help">{{ t('users.scopeDefault') }}</div>
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialog = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="busy" @click="submit">{{ editingUser ? t('common.save') : t('common.create') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { KeyRound, Pencil, Plus, Trash2, UsersRound } from 'lucide-vue-next'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, type ScopeDomain } from '../api'
import PasswordStrength from './PasswordStrength.vue'
import ScopeTags from './ScopeTags.vue'
import { useScopeMatrix } from '../composables/useScopeMatrix'
import { useIsMobile } from '../composables/useIsMobile'

interface UserItem {
  username: string
  role: string
  scopes: string[]
  // 非空且为 ldap 时表示由目录服务验证，不能重置本地密码
  auth?: string
}

const { t } = useI18n()
const isMobile = useIsMobile()
const list = ref<UserItem[]>([])
const domains = ref<ScopeDomain[]>([])
// 未启用 LDAP 验证时不允许创建 xxx@yyyy 账户，避免建出无法登录的账号
const ldapEnabled = ref(false)
const domainTitles = computed(() => {
  const m: Record<string, string> = {}
  for (const d of domains.value) {
    m[d.id] = d.title
  }
  return m
})
const { levels, groups, grantedCount, execGranted, filesGranted, applyPreset, fromScopes, toScopes } = useScopeMatrix(domains)

const dialog = ref(false)
const busy = ref(false)
// 非空表示正在编辑已有账户的授权；为空表示新建账户
const editingUser = ref('')
const form = reactive({ username: '', password: '', auth: 'local' })

async function load() {
  try {
    const [users, scopes, settings] = await Promise.all([
      api.get<UserItem[]>('/api/account/users'),
      api.get<ScopeDomain[]>('/api/account/scopes'),
      api.get<{ ldap?: { enable?: boolean } }>('/api/system/settings').catch(() => null),
    ])
    list.value = users ?? []
    domains.value = scopes ?? []
    ldapEnabled.value = !!settings?.ldap?.enable
  } catch (e) {
    // 普通账户无权访问该页面所属的账号接口，保持空列表
    ElMessage.error((e as Error).message)
  }
}

function openAdd() {
  editingUser.value = ''
  form.username = ''
  form.password = ''
  form.auth = 'local'
  // 默认全部模块只读，与升级前的只读账号一致
  fromScopes(['*:read'])
  dialog.value = true
}

function openScopes(row: UserItem) {
  editingUser.value = row.username
  fromScopes(row.scopes ?? [])
  dialog.value = true
}

async function submit() {
  const useLDAP = !editingUser.value && form.auth === 'ldap'
  // LDAP 账户的密码在目录服务中，不需要（也不应该）在 Gately 里设置
  if (!editingUser.value && (!form.username.trim() || (!useLDAP && !form.password))) {
    ElMessage.warning(t('users.required'))
    return
  }
  busy.value = true
  try {
    const scopes = toScopes()
    if (editingUser.value) {
      list.value = await api.put<UserItem[]>(`/api/account/users/${encodeURIComponent(editingUser.value)}/scopes`, { scopes })
    } else {
      const payload: Record<string, unknown> = { username: form.username.trim(), scopes, auth: form.auth }
      if (!useLDAP) {
        payload.password = form.password
      }
      list.value = await api.post<UserItem[]>('/api/account/users', payload)
    }
    dialog.value = false
    ElMessage.success(t('common.saved'))
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    busy.value = false
  }
}

async function resetPassword(row: UserItem) {
  let pwd = ''
  try {
    const r = await ElMessageBox.prompt(t('users.resetPrompt', { name: row.username }), t('users.resetPassword'), {
      inputType: 'password',
      inputPlaceholder: t('users.password'),
      confirmButtonText: t('common.save'),
      cancelButtonText: t('common.cancel'),
    })
    pwd = r.value
  } catch {
    return
  }
  try {
    await api.put(`/api/account/users/${encodeURIComponent(row.username)}`, { password: pwd })
    ElMessage.success(t('common.saved'))
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function remove(row: UserItem) {
  try {
    await ElMessageBox.confirm(t('users.deleteConfirm', { name: row.username }), t('common.delete'), {
      type: 'warning',
      confirmButtonText: t('common.delete'),
      confirmButtonClass: 'el-button--danger',
      cancelButtonText: t('common.cancel'),
    })
  } catch {
    return
  }
  try {
    list.value = await api.del<UserItem[]>(`/api/account/users/${encodeURIComponent(row.username)}`)
    ElMessage.success(t('common.deleted'))
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

onMounted(load)
</script>

<style scoped>
.desc {
  margin: 0 0 12px;
  color: var(--el-text-color-secondary);
  font-size: 13px;
  line-height: 1.6;
}
.gap {
  margin-bottom: 12px;
}
.ldap-tag {
  margin-left: 6px;
}
.ldap-hint {
  margin-bottom: 12px;
}
.perm {
  width: 100%;
  min-width: 0;
}
.perm-presets {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.perm-presets .el-button + .el-button {
  margin-left: 0;
}
.perm-count {
  margin-left: auto;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.perm-group {
  margin-top: 12px;
  border: 1px solid var(--g-border);
  border-radius: 8px;
  overflow: hidden;
}
.perm-group-title {
  padding: 6px 12px;
  font-size: 12px;
  font-weight: 600;
  color: var(--el-text-color-secondary);
  background: var(--el-fill-color-light);
}
.perm-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 6px 12px;
  border-top: 1px solid var(--g-border);
  line-height: 1.4;
}
.perm-name {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 4px 8px;
  min-width: 0;
  font-size: 13px;
}
.perm-id {
  font-size: 11px;
  color: var(--el-text-color-placeholder);
}
.perm-radio {
  flex-shrink: 0;
}
.exec-warn {
  margin-top: 12px;
}
.form-help {
  margin-top: 10px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
  line-height: 1.6;
}
</style>
