import { useAuth } from '../auth/AuthProvider'
import { setActiveOrg } from '../lib/session'

/**
 * The organisation this tab acts in. A choice only for someone who belongs to
 * more than one; otherwise just its name. Switching stores the choice (shared
 * with Broker Tools and the CMS admin panel) and reloads, so nothing on screen
 * is left over from the other organisation.
 */
export function OrgSwitcher() {
  const { user } = useAuth()
  const org = user?.org
  if (!org) return null
  const orgs = user.orgs.some((o) => o.id === org.id) ? user.orgs : [...user.orgs, org]

  if (orgs.length < 2) {
    return <p className="truncate text-xs text-gray-500" title={org.name}>{org.name}</p>
  }
  return (
    <select aria-label="Organisation" value={org.id}
      onChange={(e) => {
        setActiveOrg(e.target.value)
        window.location.reload()
      }}
      className="mt-1 w-full rounded-lg border border-gray-200 bg-white px-2 py-1 text-xs font-medium text-gray-700">
      {orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
    </select>
  )
}
