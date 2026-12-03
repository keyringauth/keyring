export default function Heading({ title, description }: { title: string, description?: string }) {
  return (
    <header className="space-y-1">
      <h2 className="text-lg font-semibold">{title}</h2>
      {description && <p className="text-sm text-muted">{description}</p>}
    </header>
  )
}
