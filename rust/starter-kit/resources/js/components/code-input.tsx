import { REGEXP_ONLY_DIGITS } from 'input-otp'
import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from '@/components/ui/input-otp'
import { Input } from '@/components/ui/input'

/** An authenticator app's codes are six digits. */
export const TOTP_LENGTH = 6

/** Past this many digits, boxes no longer fit a phone, so the code is one field. */
const MAX_BOXES = 8

type Props = {
  id?: string
  length: number
  value: string
  onChange: (value: string) => void
  disabled?: boolean
  autoFocus?: boolean
  'aria-label'?: string
}

/**
 * A one-time code, one box per digit, as the Laravel starter kit's
 * two-factor challenge. An emailed code comes as "2124 0585" and is pasted
 * that way, so spaces are dropped; a code of eight digits is split in two
 * groups of four, with smaller boxes for seven or eight digits so they fit
 * a 320px screen, and a code longer than eight is a plain field.
 */
export default function CodeInput({ id, length, value, onChange, disabled, autoFocus, 'aria-label': label = 'Code' }: Props) {
  if (length > MAX_BOXES) {
    return (
      <Input
        id={id}
        name="code"
        required
        value={value}
        onChange={event => onChange(event.target.value.replace(/\s+/g, ''))}
        disabled={disabled}
        inputMode="numeric"
        autoComplete="one-time-code"
        autoFocus={autoFocus}
        aria-label={label}
        placeholder="Code"
      />
    )
  }

  const half = length >= 8 ? Math.ceil(length / 2) : length
  const small = length >= 7
  const slots = (from: number, to: number) => Array.from({ length: to - from }, (_, index) => (
    <InputOTPSlot key={from + index} index={from + index} className={small ? 'h-8 w-6' : undefined} />
  ))

  return (
    <InputOTP
      id={id}
      name="code"
      maxLength={length}
      value={value}
      onChange={onChange}
      disabled={disabled}
      pattern={REGEXP_ONLY_DIGITS}
      pasteTransformer={pasted => pasted.replace(/\s+/g, '')}
      autoComplete="one-time-code"
      autoFocus={autoFocus}
      aria-label={label}
    >
      <InputOTPGroup>{slots(0, half)}</InputOTPGroup>
      {half < length && (
        <>
          <InputOTPSeparator />
          <InputOTPGroup>{slots(half, length)}</InputOTPGroup>
        </>
      )}
    </InputOTP>
  )
}
