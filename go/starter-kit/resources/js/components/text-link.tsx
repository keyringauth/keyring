import { Link, type InertiaLinkProps } from '@inertiajs/react'
import { cn } from '@/lib/utils'

export default function TextLink({ className, ...props }: InertiaLinkProps) {
  return <Link className={cn('underline decoration-border underline-offset-4 hover:decoration-current', className)} {...props} />
}
