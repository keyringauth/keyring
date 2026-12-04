import type { SVGAttributes } from 'react'

/**
 * Keyring's mark, from art/icon.svg: a keyhole inside a split ring. It's
 * drawn in the current text color, the ring fainter than the keyhole, so it
 * follows the theme. Its paths set their own fill, so a `fill-current` class on the
 * icon doesn't fill them in. Put your own app's mark here.
 */
export default function AppLogoIcon(props: SVGAttributes<SVGElement>) {
  return (
    <svg
      {...props}
      viewBox="7 7 50 50"
      xmlns="http://www.w3.org/2000/svg"
      stroke="currentColor"
      strokeWidth={3.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path fill="none" strokeOpacity={0.45} d="M48.54 47.98 A23 23 0 0 1 15.46 47.98 M9.89 38.34 A23 23 0 0 1 26.44 9.68" />
      <path fill="none" d="M37.56 9.68 A23 23 0 0 1 54.11 38.34 M32 21.5a6 6 0 0 1 3.2 11.1L37 42H27l1.8-9.4A6 6 0 0 1 32 21.5Z" />
    </svg>
  )
}
