import { router } from '@inertiajs/react'
import { endOtherSessions, endSession, json, listSessions, type Session } from '@keyringjs/keyring/react'
import { useCallback, useEffect, useState } from 'react'
import Heading from '@/components/heading'
import StatusMessage from '@/components/status-message'
import { Button } from '@/components/ui/button'
import { InputError } from '@/components/ui/input'
import { attempt } from '@/keyring/requests'
import SettingsLayout from '@/layouts/settings-layout'
import { formatDate } from '@/lib/utils'

interface Device {
  id: string
  name: string
  description: string
  ip: string | null
  lastActiveAt: string
  trusted: boolean
  current: boolean
  sessions: number
}

/**
 * Where the user is signed in, from Keyring's `GET /user/sessions`, and the
 * browsers they've signed in from, from `GET /user/devices`. Ending the
 * current session or revoking the current device signs this browser out.
 */
export default function Sessions() {
  const [sessions, setSessions] = useState<Session[] | null>(null)
  const [devices, setDevices] = useState<Device[] | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    const [listed, found] = await Promise.all([
      attempt(() => listSessions()),
      attempt(() => json<{ devices: Device[] }>('GET', '/user/devices')),
    ])

    setSessions(listed.result ?? [])
    setDevices(found.result?.devices ?? [])
    setError(listed.errors?.message ?? found.errors?.message ?? null)
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  // A session's `device` is the ID of the device it's on, so its name
  // comes from the devices list.
  function describe(session: Session): string {
    return devices?.find(device => device.id === session.device)?.description ?? session.name ?? 'Unknown browser'
  }

  async function change(request: () => Promise<unknown>, signsOut = false) {
    const { result, errors } = await attempt(request)
    setError(errors?.message ?? null)

    if (result !== undefined) {
      if (signsOut) {
        router.visit('/login')
      } else {
        void load()
      }
    }
  }

  return (
    <SettingsLayout title="Sessions and devices">
      <StatusMessage />
      <InputError message={error} />

      <section className="space-y-4">
        <Heading title="Sessions" description="Everywhere you're signed in right now." />
        {sessions === null ? <p className="text-sm text-muted">Loading…</p> : (
          <ul className="divide-y rounded-md border bg-card">
            {sessions.map(session => (
              <li key={session.id} className="flex flex-wrap items-center gap-3 p-4">
                <div className="min-w-0 flex-1 text-sm">
                  <p className="font-medium">
                    {session.impersonated ? `Support (${session.impersonator?.name ?? 'someone'})` : describe(session)}
                    {session.current && <span className="ml-2 text-xs text-success">This browser</span>}
                  </p>
                  <p className="text-xs text-muted">
                    {session.ip && `${session.ip} · `}signed in {formatDate(session.signedInAt)} · last active {formatDate(session.lastActiveAt)}
                    {session.remembered && ' · remembered'}
                  </p>
                </div>
                <Button variant="ghost" className="text-danger" onClick={() => void change(() => endSession(session.id), session.current)}>
                  {session.current ? 'Sign out' : 'End'}
                </Button>
              </li>
            ))}
          </ul>
        )}
        <Button variant="secondary" onClick={() => void change(() => endOtherSessions())}>Sign out everywhere else</Button>
      </section>

      <section className="space-y-4">
        <Heading title="Devices" description="Browsers you've signed in from. A trusted one isn't asked for your second factor." />
        {devices === null ? <p className="text-sm text-muted">Loading…</p> : devices.length === 0 ? (
          <p className="text-sm text-muted">No devices yet.</p>
        ) : (
          <ul className="divide-y rounded-md border bg-card">
            {devices.map(device => (
              <li key={device.id} className="flex flex-wrap items-center gap-3 p-4">
                <div className="min-w-0 flex-1 text-sm">
                  <p className="font-medium">
                    {device.description}
                    {device.current && <span className="ml-2 text-xs text-success">This browser</span>}
                    {device.trusted && <span className="ml-2 text-xs text-muted">Trusted</span>}
                  </p>
                  <p className="text-xs text-muted">
                    {device.ip && `${device.ip} · `}last active {formatDate(device.lastActiveAt)} · {device.sessions} {device.sessions === 1 ? 'session' : 'sessions'}
                  </p>
                </div>
                <Button variant="ghost" className="text-danger" onClick={() => void change(() => json('DELETE', `/user/devices/${encodeURIComponent(device.id)}`), device.current)}>
                  Revoke
                </Button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </SettingsLayout>
  )
}
