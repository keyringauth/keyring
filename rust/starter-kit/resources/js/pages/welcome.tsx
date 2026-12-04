import { Head, Link, usePage } from '@inertiajs/react'
import AppLogoIcon from '@/components/app-logo-icon'

const features = [
  'Passwords and passkeys',
  'Authenticator apps and security keys',
  'Emailed codes and recovery codes',
  'Sessions and devices you can see and sign out',
]

/** The home page, outside the app's layout, as in the Laravel starter kit. */
export default function Welcome({ canRegister }: { canRegister: boolean }) {
  const { auth, name } = usePage().props

  return (
    <>
      <Head title="Welcome" />
      <div className="flex min-h-screen flex-col items-center bg-[#FDFDFC] p-6 text-[#1b1b18] lg:justify-center lg:p-8 dark:bg-[#0a0a0a]">
        <header className="mb-6 w-full max-w-[335px] text-sm not-has-[nav]:hidden lg:max-w-4xl">
          <nav className="flex items-center justify-end gap-4">
            {auth.user ? (
              <Link
                href="/dashboard"
                className="inline-block rounded-sm border border-[#19140035] px-5 py-1.5 text-sm leading-normal text-[#1b1b18] hover:border-[#1915014a] dark:border-[#3E3E3A] dark:text-[#EDEDEC] dark:hover:border-[#62605b]"
              >
                Dashboard
              </Link>
            ) : (
              <>
                <Link
                  href="/login"
                  className="inline-block rounded-sm border border-transparent px-5 py-1.5 text-sm leading-normal text-[#1b1b18] hover:border-[#19140035] dark:text-[#EDEDEC] dark:hover:border-[#3E3E3A]"
                >
                  Sign in
                </Link>
                {canRegister && (
                  <Link
                    href="/register"
                    className="inline-block rounded-sm border border-[#19140035] px-5 py-1.5 text-sm leading-normal text-[#1b1b18] hover:border-[#1915014a] dark:border-[#3E3E3A] dark:text-[#EDEDEC] dark:hover:border-[#62605b]"
                  >
                    Register
                  </Link>
                )}
              </>
            )}
          </nav>
        </header>
        <div className="flex w-full items-center justify-center opacity-100 transition-opacity duration-750 lg:grow starting:opacity-0">
          <main className="flex w-full max-w-[335px] flex-col-reverse lg:max-w-4xl lg:flex-row">
            <div className="flex-1 rounded-br-lg rounded-bl-lg bg-white p-6 pb-12 text-[13px] leading-[20px] shadow-[inset_0px_0px_0px_1px_rgba(26,26,0,0.16)] lg:rounded-tl-lg lg:rounded-br-none lg:p-20 dark:bg-[#161615] dark:text-[#EDEDEC] dark:shadow-[inset_0px_0px_0px_1px_#fffaed2d]">
              <h1 className="mb-1 font-medium">{name}</h1>
              <p className="mb-2 text-[#706f6c] dark:text-[#A1A09A]">
                Laravel for Rust, Inertia and React, signing in with Keyring.
              </p>
              <ul className="mb-4 flex flex-col lg:mb-6">
                {features.map(feature => (
                  <li key={feature} className="relative flex items-center gap-4 py-2">
                    <span className="relative bg-white py-1 dark:bg-[#161615]">
                      <span className="flex h-3.5 w-3.5 items-center justify-center rounded-full border border-[#e3e3e0] bg-[#FDFDFC] shadow-[0px_0px_1px_0px_rgba(0,0,0,0.03),0px_1px_2px_0px_rgba(0,0,0,0.06)] dark:border-[#3E3E3A] dark:bg-[#161615]">
                        <span className="h-1.5 w-1.5 rounded-full bg-[#dbdbd7] dark:bg-[#3E3E3A]" />
                      </span>
                    </span>
                    <span>{feature}</span>
                  </li>
                ))}
              </ul>
              <ul className="flex gap-3 text-sm leading-normal">
                <li>
                  <a
                    href="https://keyringauth.com/docs"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-block rounded-sm border border-black bg-[#1b1b18] px-5 py-1.5 text-sm leading-normal text-white hover:border-black hover:bg-black dark:border-[#eeeeec] dark:bg-[#eeeeec] dark:text-[#1C1C1A] dark:hover:border-white dark:hover:bg-white"
                  >
                    Read the docs
                  </a>
                </li>
              </ul>
            </div>
            <div className="relative -mb-px flex aspect-[335/200] w-full shrink-0 items-center justify-center overflow-hidden rounded-t-lg bg-[#eef5f1] lg:mb-0 lg:-ml-px lg:aspect-auto lg:w-[438px] lg:rounded-t-none lg:rounded-r-lg dark:bg-[#0b1a13]">
              <AppLogoIcon className="size-24 fill-current text-[#1f6b4a] opacity-100 transition-all duration-750 motion-safe:starting:translate-y-6 starting:opacity-0 dark:text-[#5fbf8f]" />
              <div className="absolute inset-0 rounded-t-lg shadow-[inset_0px_0px_0px_1px_rgba(26,26,0,0.16)] lg:rounded-t-none lg:rounded-r-lg dark:shadow-[inset_0px_0px_0px_1px_#fffaed2d]" />
            </div>
          </main>
        </div>
        <div className="hidden h-14.5 lg:block" />
      </div>
    </>
  )
}
