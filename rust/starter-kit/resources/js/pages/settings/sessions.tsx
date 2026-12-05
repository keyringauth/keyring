import { Head, router } from '@inertiajs/react'
import { endOtherSessions, endSession, json, listSessions, type Session } from '@keyringjs/keyring/react'
import { LogOut, Monitor, UserCog } from 'lucide-react'
import { useCallback, useEffect, useState, type ReactNode } from 'react'
import AlertError from '@/components/alert-error'
import Heading from '@/components/heading'
import StatusMessage from '@/components/status-message'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { attempt } from '@/keyring/requests'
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
  const [busy, setBusy] = useState(false)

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
    setBusy(true)
    const { result, errors } = await attempt(request)
    setBusy(false)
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
    <>
      <Head title="Sessions and devices" />

      <h1 className="sr-only">Sessions and devices</h1>

      <StatusMessage />

      {error && <AlertError errors={[error]} />}

      <div className="space-y-6">
        <Heading variant="small" title="Sessions" description="Everywhere you're signed in right now" />

        <div className="overflow-hidden rounded-lg border border-border">
          {sessions === null ? <Loading /> : sessions.length === 0 ? (
            <p className="p-8 text-center text-sm text-muted-foreground">No sessions to show.</p>
          ) : sessions.map(session => (
            <Row
              key={session.id}
              icon={session.impersonated ? UserCog : Monitor}
              title={session.impersonated ? `Support (${session.impersonator?.name ?? 'someone'})` : describe(session)}
              badges={<>
                {session.current && <Badge variant="secondary">This browser</Badge>}
                {session.remembered && <Badge variant="outline">Remembered</Badge>}
              </>}
              details={`${session.ip ? `${session.ip} / ` : ''}Signed in ${formatDate(session.signedInAt)} / Last active ${formatDate(session.lastActiveAt)}`}
              action={(
                <Button
                  variant="ghost"
                  size="sm"
                  className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                  disabled={busy}
                  onClick={() => void change(() => endSession(session.id), session.current)}
                >
                  {session.current ? 'Sign out' : 'End'}
                </Button>
              )}
            />
          ))}
        </div>

        <Button variant="outline" disabled={busy} onClick={() => void change(() => endOtherSessions())}>
          <LogOut />
          Sign out everywhere else
        </Button>
      </div>

      <div className="space-y-6">
        <Heading variant="small" title="Devices" description="Browsers you've signed in from. A trusted one isn't asked for your second factor." />

        <div className="overflow-hidden rounded-lg border border-border">
          {devices === null ? <Loading /> : devices.length === 0 ? (
            <p className="p-8 text-center text-sm text-muted-foreground">No devices yet.</p>
          ) : devices.map(device => (
            <Row
              key={device.id}
              icon={Monitor}
              title={device.description}
              badges={<>
                {device.current && <Badge variant="secondary">This browser</Badge>}
                {device.trusted && <Badge variant="outline">Trusted</Badge>}
              </>}
              details={`${device.ip ? `${device.ip} / ` : ''}Last active ${formatDate(device.lastActiveAt)} / ${device.sessions} ${device.sessions === 1 ? 'session' : 'sessions'}`}
              action={(
                <Button
                  variant="ghost"
                  size="sm"
                  className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                  disabled={busy}
                  onClick={() => void change(() => json('DELETE', `/user/devices/${encodeURIComponent(device.id)}`), device.current)}
                >
                  Revoke
                </Button>
              )}
            />
          ))}
        </div>
      </div>
    </>
  )
}

Sessions.layout = {
  breadcrumbs: [
    {
      title: 'Sessions and devices',
      href: '/settings/sessions',
    },
  ],
}

function Row({ icon: Icon, title, badges, details, action }: { icon: typeof Monitor, title: string, badges: ReactNode, details: string, action: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 border-b p-4 last:border-b-0">
      <div className="flex min-w-0 items-center gap-4">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-muted">
          <Icon className="h-5 w-5 text-muted-foreground" />
        </div>
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <p className="font-medium tracking-tight">{title}</p>
            {badges}
          </div>
          <p className="text-sm text-muted-foreground">{details}</p>
        </div>
      </div>
      {action}
    </div>
  )
}

function Loading() {
  return (
    <div className="space-y-3 p-4" role="status" aria-label="Loading">
      <Skeleton className="h-4 w-1/2" />
      <Skeleton className="h-4 w-3/4" />
    </div>
  )
}
