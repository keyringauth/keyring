import { Check, Copy } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { useClipboard } from '@/hooks/use-clipboard'

/** Recovery codes to save, with a button to copy them all, beside any `actions`. */
export default function RecoveryCodeList({ codes, actions }: { codes: string[], actions?: ReactNode }) {
  const [copied, copy] = useClipboard()
  const text = codes.join('\n')
  const Icon = copied === text ? Check : Copy

  return (
    <div className="space-y-3">
      <div className="grid gap-1 rounded-lg bg-muted p-4 font-mono text-sm" role="list" aria-label="Recovery codes">
        {codes.map(code => (
          <div key={code} role="listitem" className="select-text">{code}</div>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {actions}
        <Button type="button" variant="outline" onClick={() => void copy(text)}>
          <Icon />
          {copied === text ? 'Copied' : 'Copy codes'}
        </Button>
      </div>
    </div>
  )
}
