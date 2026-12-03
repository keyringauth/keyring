/** Joins class names, skipping the empty ones. */
export function cn(...classes: Array<string | false | null | undefined>): string {
  return classes.filter(Boolean).join(' ')
}

/** An ISO 8601 date as the browser's locale writes it, or "never". */
export function formatDate(value: string | null | undefined): string {
  return value ? new Date(value).toLocaleString() : 'never'
}
