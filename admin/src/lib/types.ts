// Shapes returned by AllSet Identity (app/api/v1/admin.py, app/permissions/payload.py).

/** resource -> action -> granted scopes. An absent action is denied. */
export type Permissions = Record<string, Record<string, string[]>>

export interface AppBlock {
  access: boolean
  primary_role: string | null
  permissions: Permissions
  attributes: Record<string, string>
}

export interface OrgSummary {
  id: string
  slug: string
  name: string
}

export interface ActiveOrg extends OrgSummary {
  features: string[]
  via_platform: boolean
}

export interface IdentityUser {
  active: boolean
  user_id: string
  email: string
  full_name: string
  phone: string
  is_platform_admin: boolean
  /** The organisations the switcher offers. */
  orgs: OrgSummary[]
  /** The one this session acts in, or null with the reason in org_error. */
  org: ActiveOrg | null
  org_error: 'not_a_member' | 'org_suspended' | 'no_membership' | null
  /** In that organisation. */
  roles: string[]
  role_labels: string[]
  is_active: boolean
  apps: Record<string, AppBlock>
}

/** GET /admin/me: what the console may offer here. */
export interface ConsoleMe {
  org_id: string | null
  /** Add members, assign roles, edit roles and grants, change logins. */
  can_manage: boolean
  /** Also: the shared services and keys, and logins shared with other organisations. */
  is_platform_admin: boolean
}

export interface Session {
  access_token: string
  refresh_token: string | null
  expires_in: number
  user: IdentityUser
}

export interface AdminUser {
  user_id: string
  email: string
  full_name: string
  phone: string
  roles: string[]
  role_labels: string[]
  /** service -> attribute -> value */
  attributes: Record<string, Record<string, string>>
  /** The login, in every organisation. */
  is_active: boolean
  /** In this organisation only. */
  membership_status: 'active' | 'suspended'
  /** The login is shared with another organisation: only a platform admin changes it. */
  in_other_orgs: boolean
  created_at: string | null
  apps: Record<string, AppBlock>
}

/** POST /admin/users. password_ignored: they already had a login, and only joined. */
export interface CreatedUser extends AdminUser {
  membership_added: boolean
  password_ignored: boolean
}

export interface Role {
  key: string
  label: string
  description: string
  priority: number
  is_superuser: boolean
  exclusive_group: string | null
  members: number
  apps: string[]
}

export interface RolesResponse {
  roles: Role[]
  exclusive_groups: string[][]
}

export interface ServiceSummary {
  key: string
  name: string
  description: string
  is_system: boolean
  is_active: boolean
  grants_version: number
  manifest_pushed_at: string | null
  resources: number
  retired_resources: number
}

export interface CatalogueAction {
  key: string
  label: string
  retired: boolean
}

export interface CatalogueScope {
  key: string
  label: string
  is_all: boolean
  retired: boolean
}

export interface CatalogueResource {
  key: string
  label: string
  description: string
  retired: boolean
  actions: CatalogueAction[]
  scopes: CatalogueScope[]
}

export interface CatalogueAttribute {
  key: string
  label: string
  kind: string
  options: string[]
  retired: boolean
}

export interface ServiceKey {
  id: string
  key_prefix: string
  label: string
  created_at: string
  created_by: string | null
  revoked_at: string | null
}

export interface ServiceDetail {
  key: string
  name: string
  description: string
  is_system: boolean
  is_active: boolean
  grants_version: number
  manifest_pushed_at: string | null
  resources: CatalogueResource[]
  attributes: CatalogueAttribute[]
  keys?: ServiceKey[]
}

/** role -> resource -> action -> scopes */
export type Grants = Record<string, Record<string, Record<string, string[]>>>

export interface GrantsResponse {
  service: string
  version: number
  editable: boolean
  grants: Grants
  roles: { key: string; label: string; is_superuser: boolean }[]
}

export interface AuditEntry {
  id: number
  at: string
  actor_user_id: string | null
  actor_email: string
  action: string
  target_type: string
  target_key: string
  before: unknown
  after: unknown
  /** Platform staff acting in an organisation they are not a member of (db/008). */
  via_platform?: boolean
}

/** /platform/organizations: platform staff only. */
export interface Organisation {
  id: string
  slug: string
  name: string
  status: 'active' | 'suspended'
  features: string[]
  /** Active members. */
  members: number
}

export interface PlatformFeature {
  key: string
  label: string
  /** A feature tied to a service closes that whole service when off. */
  service: string | null
}

export interface OrganisationsResponse {
  organizations: Organisation[]
  features: PlatformFeature[]
}

export interface CreatedOrganisation {
  organization: Organisation
  admin: { user_id: string; email: string; password_ignored: boolean }
}

export interface IngestKey {
  id: string
  key_prefix: string
  label: string
  created_at: string
  created_by: string | null
  revoked_at: string | null
}

export interface CreatedIngestKey {
  id: string
  key: string
  prefix: string
  label: string
}

export interface CreatedKey {
  id: string
  service: string
  key: string
  prefix: string
  label: string
}
