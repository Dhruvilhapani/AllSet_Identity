import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'

import { Badge, Button, Card, ConfirmDialog, ErrorBox, Loading, Modal, Notice, PageHeader, Table,
  TextInput } from '../components/ui'
import { api } from '../lib/api'
import { keys, useConsoleMe, useIngestKeys, useOrganisations } from '../lib/queries'
import { setActiveOrg } from '../lib/session'
import type { CreatedIngestKey, CreatedOrganisation, IngestKey, Organisation, PlatformFeature } from '../lib/types'
import { when } from './ServicesPage'

const SLUG_PATTERN = /^[a-z][a-z0-9-]{1,39}$/

/** Open the organisation as its superuser (audited as via_platform), on its Users page. */
function enter(org: Organisation) {
  setActiveOrg(org.id)
  window.location.hash = '#/users'
  window.location.reload()
}

function PlatformOnly({ children }: { children: React.ReactNode }) {
  const me = useConsoleMe()
  if (me.isLoading) return <Loading what="Checking your access" />
  if (!me.data?.is_platform_admin) return <ErrorBox error="Organisations are managed by platform admins only." />
  return <>{children}</>
}

export function OrganisationsPage() {
  return <PlatformOnly><OrganisationsList /></PlatformOnly>
}

function OrganisationsList() {
  const orgs = useOrganisations()
  const [creating, setCreating] = useState(false)

  return (
    <>
      <PageHeader title="Organisations"
        description="Every customer on the platform. Create one with its first admin, switch its features, or enter it to manage its members and roles."
        actions={<Button onClick={() => setCreating(true)}>New organisation</Button>} />
      <ErrorBox error={orgs.error} />
      {orgs.isLoading ? <Loading what="Loading organisations" /> : (
        <Table head={['Organisation', 'Slug', 'Members', 'Features', 'Status', '']}>
          {(orgs.data?.organizations ?? []).map((org) => (
            <tr key={org.id} className="align-top hover:bg-gray-50">
              <td className="px-4 py-2.5">
                <Link to={`/organisations/${org.id}`} className="font-medium text-brand-700 hover:underline">{org.name}</Link>
              </td>
              <td className="px-4 py-2.5 font-mono text-xs text-gray-700">{org.slug}</td>
              <td className="px-4 py-2.5 text-gray-700">{org.members}</td>
              <td className="px-4 py-2.5 text-xs text-gray-600">
                {featureLabels(org.features, orgs.data?.features ?? []) || '—'}
              </td>
              <td className="px-4 py-2.5">
                {org.status === 'active' ? <Badge variant="green">Active</Badge> : <Badge variant="red">Suspended</Badge>}
              </td>
              <td className="px-4 py-2.5 text-right">
                <Button variant="ghost" onClick={() => enter(org)}>Enter</Button>
              </td>
            </tr>
          ))}
        </Table>
      )}
      {creating && <CreateDialog features={orgs.data?.features ?? []} onClose={() => setCreating(false)} />}
    </>
  )
}

function featureLabels(enabled: string[], features: PlatformFeature[]): string {
  return features.filter((f) => enabled.includes(f.key)).map((f) => f.label).join(', ')
}

function FeatureChecks({ features, selected, onChange, disabled = false }: {
  features: PlatformFeature[]; selected: string[]; onChange: (keys: string[]) => void; disabled?: boolean
}) {
  return (
    <fieldset disabled={disabled}>
      <legend className="mb-2 text-xs font-semibold uppercase tracking-wide text-gray-600">Features</legend>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        {features.map((f) => (
          <label key={f.key} className="flex cursor-pointer items-start gap-2 rounded-lg border border-gray-200 p-2.5 text-sm hover:bg-gray-50">
            <input type="checkbox" className="mt-0.5" checked={selected.includes(f.key)}
              onChange={() => onChange(selected.includes(f.key) ? selected.filter((k) => k !== f.key) : [...selected, f.key])} />
            <span>
              <span className="font-medium text-gray-900">{f.label}</span>
              {f.service && <span className="block text-xs text-gray-500">Off closes the whole service</span>}
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}

function CreateDialog({ features, onClose }: { features: PlatformFeature[]; onClose: () => void }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [selected, setSelected] = useState<string[]>([])
  const [email, setEmail] = useState('')
  const [fullName, setFullName] = useState('')
  const [password, setPassword] = useState('')
  const [done, setDone] = useState<CreatedOrganisation | null>(null)

  const create = useMutation({
    mutationFn: () => api.post<CreatedOrganisation>('/platform/organizations', {
      slug, name: name.trim(), features: selected,
      admin: { email: email.trim(), password, full_name: fullName.trim() },
    }),
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: keys.organisations })
      setDone(created)
    },
  })
  const slugError = slug && !SLUG_PATTERN.test(slug)
    ? 'Lowercase letters, digits and -, starting with a letter (2-40 characters).' : null

  function submit(e: FormEvent) {
    e.preventDefault()
    create.mutate()
  }

  if (done) {
    return (
      <Modal open title={`${done.organization.name} is ready`} onClose={onClose} footer={<>
        <Button variant="secondary" onClick={onClose}>Close</Button>
        <Button onClick={() => navigate(`/organisations/${done.organization.id}`)}>Open</Button>
      </>}>
        <div className="space-y-3 text-sm text-gray-700">
          <p>{done.admin.email} is its admin.</p>
          {done.admin.password_ignored
            ? <Notice tone="blue">They already had an AllSet login, so they sign in with their own password; the one you typed was not used.</Notice>
            : <Notice tone="blue">Hand them the password privately; nothing was emailed. They can change it after signing in.</Notice>}
        </div>
      </Modal>
    )
  }

  return (
    <Modal open title="New organisation" size="lg" onClose={onClose} footer={<>
      <Button variant="secondary" onClick={onClose}>Cancel</Button>
      <Button type="submit" form="org-form" loading={create.isPending}
        disabled={!name.trim() || !slug || Boolean(slugError) || !email.trim() || password.length < 10}>Create</Button>
    </>}>
      <form id="org-form" onSubmit={submit} className="space-y-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <TextInput label="Name" required value={name} onChange={(e) => setName(e.target.value)} />
          <TextInput label="Slug" required value={slug} error={slugError}
            onChange={(e) => setSlug(e.target.value)} help="Fixed once created; used in webhook URLs." />
        </div>
        <FeatureChecks features={features} selected={selected} onChange={setSelected} />
        <p className="text-sm text-gray-600">
          It starts with AllSet&apos;s roles and permissions, without Tech. Its first admin holds its Admin role:
        </p>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <TextInput label="Admin email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
          <TextInput label="Admin full name" value={fullName} onChange={(e) => setFullName(e.target.value)} />
        </div>
        <TextInput label="Admin password" type="password" autoComplete="new-password" required value={password}
          onChange={(e) => setPassword(e.target.value)}
          help="At least 10 characters. Not used if the email already has an AllSet login." />
        <ErrorBox error={create.error} />
      </form>
    </Modal>
  )
}

export function OrganisationDetailPage() {
  return <PlatformOnly><OrganisationDetail /></PlatformOnly>
}

function OrganisationDetail() {
  const { id = '' } = useParams()
  const orgs = useOrganisations()
  const org = orgs.data?.organizations.find((o) => o.id === id)

  if (orgs.isLoading) return <Loading what="Loading organisation" />
  if (orgs.error || !org) return <ErrorBox error={orgs.error ?? 'Organisation not found'} />

  return (
    <>
      <p className="mb-2 text-sm"><Link to="/organisations" className="text-brand-700 hover:underline">← Organisations</Link></p>
      <PageHeader title={org.name} description={<code className="text-xs">{org.slug} · {org.id}</code>}
        actions={<Button onClick={() => enter(org)}>Enter organisation</Button>} />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="space-y-6">
          <SettingsCard org={org} />
          <FeaturesCard org={org} features={orgs.data?.features ?? []} />
        </div>
        <IngestKeysCard org={org} />
      </div>
    </>
  )
}

function useOrganisationMutation<T>(fn: (body: T) => Promise<unknown>) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: keys.organisations }),
  })
}

function SettingsCard({ org }: { org: Organisation }) {
  const [name, setName] = useState(org.name)
  const [confirming, setConfirming] = useState(false)
  const update = useOrganisationMutation((body: { name?: string; status?: string }) =>
    api.patch(`/platform/organizations/${org.id}`, body))
  const suspended = org.status === 'suspended'

  return (
    <Card title="Organisation">
      <div className="space-y-4">
        <TextInput label="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <div className="flex flex-wrap gap-2">
          <Button disabled={!name.trim() || name === org.name} loading={update.isPending}
            onClick={() => update.mutate({ name: name.trim() })}>Save</Button>
          <Button variant={suspended ? 'secondary' : 'danger'} onClick={() => setConfirming(true)}>
            {suspended ? 'Reactivate' : 'Suspend'}
          </Button>
        </div>
        {suspended && <Notice>Suspended: its members are refused by every service. You can still enter it.</Notice>}
        <ErrorBox error={update.error} />
      </div>
      <ConfirmDialog open={confirming} danger={!suspended} busy={update.isPending} error={update.error}
        title={suspended ? `Reactivate ${org.name}?` : `Suspend ${org.name}?`}
        confirmLabel={suspended ? 'Reactivate' : 'Suspend'}
        message={suspended
          ? 'Its members get their access back within about a minute.'
          : 'Every member loses access to it within about a minute. Nothing is deleted.'}
        onClose={() => { setConfirming(false); update.reset() }}
        onConfirm={() => update.mutate({ status: suspended ? 'active' : 'suspended' },
          { onSuccess: () => setConfirming(false) })} />
    </Card>
  )
}

function FeaturesCard({ org, features }: { org: Organisation; features: PlatformFeature[] }) {
  const [selected, setSelected] = useState(org.features)
  const save = useOrganisationMutation((body: { features: Record<string, boolean> }) =>
    api.put(`/platform/organizations/${org.id}/features`, body))
  const dirty = [...selected].sort().join() !== [...org.features].sort().join()

  return (
    <Card title="Features" actions={
      <Button disabled={!dirty} loading={save.isPending}
        onClick={() => save.mutate({ features: Object.fromEntries(features.map((f) => [f.key, selected.includes(f.key)])) })}>
        Save
      </Button>}>
      <div className="space-y-3">
        <FeatureChecks features={features} selected={selected} onChange={setSelected} />
        <p className="text-xs text-gray-500">Services refuse a feature that is off, and hide it, within about a minute.</p>
        <ErrorBox error={save.error} />
      </div>
    </Card>
  )
}

function IngestKeysCard({ org }: { org: Organisation }) {
  const queryClient = useQueryClient()
  const keysQuery = useIngestKeys(org.id)
  const [label, setLabel] = useState('')
  const [created, setCreated] = useState<CreatedIngestKey | null>(null)
  const [revoking, setRevoking] = useState<IngestKey | null>(null)
  const refresh = () => void queryClient.invalidateQueries({ queryKey: keys.ingestKeys(org.id) })

  const create = useMutation({
    mutationFn: () => api.post<CreatedIngestKey>(`/platform/organizations/${org.id}/ingest-keys`, { label: label.trim() }),
    onSuccess: (key) => { setCreated(key); setLabel(''); refresh() },
  })
  const revoke = useMutation({
    mutationFn: (keyId: string) => api.del(`/platform/organizations/${org.id}/ingest-keys/${keyId}`),
    onSuccess: () => { setRevoking(null); refresh() },
  })

  return (
    <Card title="Telephony ingest keys">
      <div className="space-y-4">
        <p className="text-sm text-gray-600">
          The telephony platform sends one with each call it records, so the call lands in this organisation.
          Generate one per telephony account.
        </p>
        <div className="flex items-end gap-2">
          <div className="flex-1">
            <TextInput label="Label" placeholder="e.g. exotel prod" value={label} onChange={(e) => setLabel(e.target.value)} />
          </div>
          <Button loading={create.isPending} onClick={() => create.mutate()}>Generate key</Button>
        </div>
        <ErrorBox error={create.error ?? keysQuery.error} />
        <ul className="divide-y divide-gray-100 text-sm">
          {(keysQuery.data ?? []).map((k) => (
            <li key={k.id} className="flex items-center justify-between py-2">
              <span>
                <code className="text-xs">{k.key_prefix}…</code> <span className="text-gray-700">{k.label}</span>
                <span className="block text-xs text-gray-500">Created {when(k.created_at)}
                  {k.revoked_at && <> · revoked {when(k.revoked_at)}</>}</span>
              </span>
              {k.revoked_at ? <Badge variant="red">Revoked</Badge>
                : <Button variant="ghost" className="text-red-600" onClick={() => setRevoking(k)}>Revoke</Button>}
            </li>
          ))}
          {keysQuery.data && !keysQuery.data.length && <li className="py-2 text-gray-500">No keys yet.</li>}
        </ul>
      </div>

      <Modal open={created !== null} title="Copy the new key now" onClose={() => setCreated(null)}
        footer={<Button onClick={() => setCreated(null)}>Done</Button>}>
        <div className="space-y-3 text-sm">
          <Notice>This is the only time the key is shown. Only its hash is stored.</Notice>
          <code className="block break-all rounded-lg bg-gray-100 p-3 text-xs">{created?.key}</code>
        </div>
      </Modal>
      <ConfirmDialog open={revoking !== null} danger title="Revoke this key?" confirmLabel="Revoke"
        busy={revoke.isPending} error={revoke.error}
        message="Calls sent with it are refused from then on."
        onClose={() => { setRevoking(null); revoke.reset() }}
        onConfirm={() => revoking && revoke.mutate(revoking.id)} />
    </Card>
  )
}
