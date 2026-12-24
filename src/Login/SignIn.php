<?php

declare(strict_types=1);

namespace Keyring\Login;

use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Keyring\Activity\SecurityLog;
use Keyring\Changes\FreezeSkips;
use Keyring\Devices\DeviceManager;
use Keyring\Enrollment\EnrollmentStore;
use Keyring\Enums\Purpose;
use Keyring\Events\Authenticated;
use Keyring\Events\Confirmed;
use Keyring\Events\NewDeviceSignedIn;
use Keyring\Features;
use Keyring\Impersonation\Impersonation;
use Keyring\KeyringManager;
use Keyring\Models\Authenticator;
use Keyring\Models\SecurityEvent;
use Keyring\Sessions\ReplacedSessions;
use Keyring\Sessions\SessionAssurance;
use Keyring\Sessions\Sessions;
use Throwable;

/**
 * The one place a user becomes signed in (after a login or registration)
 * or confirms it's them (step-up). Everything that should happen at those
 * moments happens here.
 */
class SignIn
{
    /**
     * Where the "was this you?" alerts of a sign in are kept: flashed to the
     * session under this key, and set on the request's attributes too, for
     * the response to the request that signed in.
     */
    public const string ALERTS = 'keyring.alerts';

    public function __construct(
        protected KeyringManager $keyring,
        protected SessionAssurance $assurance,
        protected DeviceManager $devices,
        protected Sessions $sessions,
        protected SecurityLog $log,
        protected Detours $detours,
    ) {}

    public function complete(Request $request, Attempt $attempt): void
    {
        $user = $attempt->user();

        if (! $this->keyring->belongsToGuard($user) || ! $this->keyring->allowsSignIn($user)) {
            throw KeptOut::as($this->keyring->username());
        }

        // Signing in on a session that still holds an impersonation, one
        // whose user was deleted say, leaves nothing parked for the next
        // request to go back to. When the registry fails at that, the
        // browser is signed out before it's thrown on, rather than carrying
        // on as whoever it was impersonating, on an impersonation that has
        // been announced as ended. The guard's sign-out tries the parked
        // session again.
        try {
            app(Impersonation::class)->signedOut($request);
        } catch (Throwable $e) {
            $this->signOutGuard($request);

            throw $e;
        }

        // Remembered as replaced before the guard gives the session a new
        // ID and destroys the old one, so a request sent alongside can't
        // find it gone without finding it remembered (ReplacedSessions).
        app(ReplacedSessions::class)->replace($request);

        // All of it or none: the guard is signed in from the moment its
        // login() writes the session, before its own remember token save
        // and Login listeners have run, and a sign in that failed before
        // its session was registered and looked at again would otherwise
        // be left signed in, for the session middleware to take up as one
        // the app started itself.
        try {
            $this->keyring->guard()->login($user, $attempt->remember);

            $request->session()->regenerate(true);
            $this->assurance->reset($attempt->verifications);
            $this->detours->forget($request);

            // Sign-in methods being added, and challenges for getting past a
            // freeze, were begun by whoever was signed in before, if anyone:
            // nothing of theirs is carried over to this account.
            $request->session()->forget([EnrollmentStore::KEY, FreezeSkips::OPTIONS]);

            $device = $this->devices->signIn(
                $request,
                $user,
                provedSecondFactor: Requirement::aal2()->isMetBy($attempt->verifications),
                trust: $this->earnedTrust($attempt),
            );

            $new = $device?->wasRecentlyCreated === true;

            $this->sessions->start($request, $user, $device, $this->assurance->level(), remembered: $attempt->remember);

            $ended = $this->changedMeanwhile($user) || ! $attempt->keepsItsAuthenticators();
        } catch (Throwable $e) {
            // Whatever failed may fail again as the session is ended (the
            // registry, say), and the guard has to be signed out all the
            // same.
            try {
                $this->out($request, onlyThisBrowser: true);
            } catch (Throwable) {
                $this->signOutGuard($request);
            }

            throw $e;
        }

        // A password reset or change, an email change or its undo, or a
        // sign-in method taken off the account signs out the sessions
        // registered by then. This one was still being checked, and is only
        // registered now, so it was looked at again: with the new password
        // or address saved, or a method this sign in proved gone, it ends
        // here.
        if ($ended) {
            // The change stopped trusting every device before this one was
            // recorded, so whatever trust it was just given goes too. Signed
            // out whatever happens to that.
            try {
                $this->sessions->distrustDevices($user);
            } finally {
                $this->out($request, onlyThisBrowser: true);
            }

            throw KeptOut::as($this->keyring->username());
        }

        Authenticated::dispatch($user, $attempt, $device);

        // "Was this you?" for anything suspicious since they last signed in.
        // A browser the account hasn't used before could be whoever caused
        // them, so they wait for one it has: one the account had already
        // used when they happened. A browser first seen since could be
        // whoever caused those, on its second visit.
        $alerts = $new ? [] : $this->log->pullAlerts($user, since: $device?->created_at)->map(fn (SecurityEvent $event) => [
            'type' => $event->type,
            'factor' => $event->factor,
            'at' => $event->created_at->toIso8601String(),
            'ip' => $event->ip,
        ])->all();

        // Flashed for the next page, JSON requests included: a client such
        // as @laravel/passkeys signs in with JSON and then loads a page that
        // reads the session. The JSON answer carries them too, from the
        // request, so a frontend Laravel doesn't serve has them without a
        // second request.
        $request->session()->flash(static::ALERTS, $alerts);
        $request->attributes->set(static::ALERTS, $alerts);

        if ($new) {
            NewDeviceSignedIn::dispatch($user, $device);
        }
    }

    /**
     * Sign the guard out of this browser, and empty its session, without
     * the registry: for when that is what failed. The "remember me" token
     * is left as it is.
     */
    protected function signOutGuard(Request $request): void
    {
        $guard = $this->keyring->guard();

        $guard instanceof SessionGuard ? $guard->logoutCurrentDevice() : $guard->logout();
        $request->session()->invalidate();
    }

    /**
     * Whether this login may mark the device trusted: the user asked, and it
     * verified two categories on an account whose email is proven. Otherwise
     * a second factor enrolled later would be skipped on a device that never
     * proved one.
     */
    protected function earnedTrust(Attempt $attempt): bool
    {
        $user = $attempt->user();

        return $attempt->trustDevice
            && Requirement::aal2()->isMetBy($attempt->verifications)
            && (! Features::enabled(Features::emailVerification()) || ! $user instanceof MustVerifyEmail || $user->hasVerifiedEmail());
    }

    /**
     * Whether the password or the email address is no longer the one this
     * request loaded and checked. Read after the session is registered: if
     * they're still the same, a change hasn't saved yet, and its sign-out
     * will find this session.
     */
    protected function changedMeanwhile(Authenticatable&Model $user): bool
    {
        $now = $user->newQuery()->whereKey($user->getKey())->first();
        $email = $this->keyring->email();

        return ! $now instanceof Authenticatable
            || ! hash_equals((string) $user->getAuthPassword(), (string) $now->getAuthPassword())
            || $user->getAttribute($email) !== $now->getAttribute($email);
    }

    public function confirm(Request $request, Attempt $attempt): void
    {
        // A copy of the session from before must not carry on signed in
        // beside the one that just proved more.
        $this->sessions->rotate($request);
        // Laravel's own password.confirm takes it as the owner's say, which
        // only what the account counts on can be. Nor can a code of a new
        // set of recovery codes, which may have been made from a copy. Beside
        // a factor that isn't registered, a confirm only ends something.
        $this->assurance->confirm($attempt->verifications, $attempt->keyring()->unregistered() !== []
            ? []
            : $attempt->keyring()->counted()->withoutNewRecoveryCodes()->verificationsOf($attempt->added()));
        $this->sessions->elevate($request, $this->assurance->level());

        Confirmed::dispatch($attempt->user(), $attempt);
    }

    /**
     * Count a sign-in method the user just added as verified in this
     * session: confirming it took proving it, here and now. The recovery
     * codes that come with a first second factor are then handed to a
     * session that has proved two, as NIST SP 800-63B-4 asks of codes
     * delivered online (Sec. 3.1.2.1). Like any proof, it changes the
     * session ID. $verification is what adding it proved, for a factor
     * that knows better than "now": a link at an identity provider that
     * let the user straight through on an old session there.
     */
    public function enrolled(Request $request, Authenticator $authenticator, ?Verification $verification = null): void
    {
        $this->sessions->rotate($request);
        $this->assurance->record([$verification ?? Verification::of($authenticator)]);
        $this->sessions->elevate($request, $this->assurance->level());
    }

    /**
     * Sign the current user out of this session. Returns who it was.
     *
     * Signing out on purpose changes the "remember me" token, as Laravel
     * does. A session that ends on its own (a timeout, say) leaves the token
     * alone, or one ending would sign out every remembered browser: its
     * record is revoked, and that is what stops this browser's cookies
     * bringing it back (Sessions::end). Nor does signing out of an
     * impersonation: the token is the user's, and they didn't sign out.
     * When the registry fails then, it's the impersonator's token that's
     * cycled, if any: the browser's "remember me" cookies are theirs, and
     * their parked session, which would refuse them, may still be open
     * (Impersonation::signedOut).
     */
    public function out(Request $request, bool $onlyThisBrowser = false): ?Authenticatable
    {
        $guard = $this->keyring->guard();
        $user = $guard->user();
        $impersonating = app(Impersonation::class)->active($request);

        // Signing out of an impersonation is the impersonator's doing, so
        // the user's own "remember me" token is left alone.
        $onlyThisBrowser = $onlyThisBrowser || $impersonating;

        // Before the record is revoked, which would sign out a copy of a
        // cookie session sent alongside, and before the session is emptied
        // (ReplacedSessions).
        app(ReplacedSessions::class)->replace($request);

        // Signed out whatever happens to the registry: a revocation that
        // fails is thrown on, but never leaves the browser signed in with no
        // record, for the next request to register afresh. The
        // impersonator's parked session ends with this one.
        try {
            if ($impersonating) {
                app(Impersonation::class)->signedOut($request);
            }

            // A sign-out the user asked for, as a request sent alongside
            // gave the session a new record (Sessions::rotate), follows it
            // there. Ending only the record this request started on would
            // leave the browser signed in on the new one: its answer, sent
            // with the session from before, isn't saved (ReplacedSessions).
            // Not while impersonating, which only signs out this browser.
            if (! $onlyThisBrowser && $user !== null && ($session = $this->sessions->current($request))?->replacedBy !== null) {
                $this->sessions->endLatest($user, $session);
            }

            $this->sessions->end($request);
        } finally {
            $onlyThisBrowser && $guard instanceof SessionGuard ? $guard->logoutCurrentDevice() : $guard->logout();
            $this->assurance->flush();

            $request->session()->invalidate();
            $request->session()->regenerateToken();
        }

        return $user;
    }

    /**
     * Sign in a user who just proved something outside the pipeline, like
     * choosing a password at registration.
     *
     * @param  list<Verification>  $verifications
     */
    public function as(Request $request, Authenticatable&Model $user, array $verifications, bool $remember = false): void
    {
        $this->complete($request, Attempt::start(Purpose::Login, $user, $remember, verifications: $verifications));
    }
}
