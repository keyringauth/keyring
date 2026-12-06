<?php

declare(strict_types=1);

namespace Keyring\Notifications;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Keyring\Devices\Location;
use Keyring\Events;
use Keyring\KeyringManager;
use Keyring\Login\Verification;
use Keyring\Support\Throttle;
use Keyring\Support\Url;

/**
 * Sends the notification for each security notice: Keyring's own, or the
 * app's from Keyring::notifications(). One the app turned off isn't sent.
 */
class SendSecurityNotifications
{
    public function __construct(
        protected KeyringManager $keyring,
    ) {}

    /**
     * @return array<class-string, string>
     */
    public function subscribe(Dispatcher $events): array
    {
        return [
            Events\NewDeviceSignedIn::class => 'newDevice',
            Events\UnrecordedDeviceSignedIn::class => 'unrecordedDevice',
            Events\PasswordChanged::class => 'passwordChanged',
            Events\PasswordReset::class => 'passwordReset',
            Events\PasswordRemoved::class => 'passwordRemoved',
            Events\AuthenticatorAdded::class => 'authenticatorAdded',
            Events\AuthenticatorRemoved::class => 'authenticatorRemoved',
            Events\FactorFailed::class => 'factorFailed',
            Events\RecoveryCodeUsed::class => 'recoveryCodeUsed',
            Events\RecoveryCodesGenerated::class => 'recoveryCodesGenerated',
            Events\RiskAssessed::class => 'riskAssessed',
            Events\CloneSuspected::class => 'cloneSuspected',
            Events\AccountLocked::class => 'accountLocked',
            Events\EmailChanged::class => 'emailChanged',
            Events\EmailChangeReverted::class => 'emailChangeReverted',
        ];
    }

    public function newDevice(Events\NewDeviceSignedIn $event): void
    {
        $this->send($event->user, 'new_device', ['url' => $event->revokeUrl()]);
    }

    /**
     * The same notice, with no "this wasn't me" link: there's no device for
     * it to sign out.
     */
    public function unrecordedDevice(Events\UnrecordedDeviceSignedIn $event): void
    {
        $this->send($event->user, 'new_device');
    }

    public function passwordChanged(Events\PasswordChanged $event): void
    {
        $this->send($event->user, 'password_changed');
    }

    /**
     * The reset link went to the account's address, so whoever finished the
     * reset reads that mailbox. It's told even if nobody verified it before.
     */
    public function passwordReset(Events\PasswordReset $event): void
    {
        $this->send($event->user, 'password_changed', addressProven: true);
    }

    public function passwordRemoved(Events\PasswordRemoved $event): void
    {
        $this->send($event->user, 'password_removed');
    }

    public function authenticatorAdded(Events\AuthenticatorAdded $event): void
    {
        $this->send($event->user, 'authenticator_added', ['name' => $event->authenticator->name, ...$this->authenticatorsPage()]);
    }

    public function authenticatorRemoved(Events\AuthenticatorRemoved $event): void
    {
        $this->send($event->user, 'authenticator_removed', ['name' => $event->authenticator->name]);
    }

    /**
     * A later step of a login failed once the first had passed. After the
     * password, the notice says the password was used. After another first
     * step, such as an identity provider, it names that sign-in method
     * instead, and says nothing about the password.
     */
    public function factorFailed(Events\FactorFailed $event): void
    {
        $first = $event->firstFactor();

        if ($event->attempt === null || $first === null) {
            return;
        }

        $user = $event->attempt->user();

        $this->send($user, 'second_factor_failed', $event->afterPassword() ? [] : ['name' => $this->nameOf($user, $first)]);
    }

    public function recoveryCodeUsed(Events\RecoveryCodeUsed $event): void
    {
        $this->send($event->authenticator->user(), 'recovery_code_used', ['remaining' => $event->remaining]);
    }

    /**
     * New codes end the old ones, whether the user asked for them or they
     * came with a sign-in method.
     */
    public function recoveryCodesGenerated(Events\RecoveryCodesGenerated $event): void
    {
        $this->send($event->user, 'recovery_codes_generated', $this->authenticatorsPage());
    }

    public function riskAssessed(Events\RiskAssessed $event): void
    {
        if ($event->action->notify) {
            $this->send($event->user, 'suspicious_activity', ['reasons' => implode(' ', $event->risk->reasons())]);
        }
    }

    public function cloneSuspected(Events\CloneSuspected $event): void
    {
        $this->send($event->authenticator->user(), 'clone_suspected', ['name' => $event->authenticator->name]);
    }

    /**
     * The account stays locked until its password is reset, so the notice
     * carries the way to the reset form when the app has one. The device
     * and IP are those of the attempt that locked it.
     */
    public function accountLocked(Events\AccountLocked $event): void
    {
        $this->send($event->user, 'account_locked', Route::has('password.request') ? ['url' => Url::route('password.request')] : []);
    }

    /**
     * The app's page for sign-in methods ("authenticators_url"), where the
     * owner can remove one they didn't add, when it has one.
     *
     * @return array{url?: string}
     */
    protected function authenticatorsPage(): array
    {
        $url = config('keyring.authenticators_url');

        return is_string($url) && $url !== '' ? ['url' => Url::page($url)] : [];
    }

    /**
     * The user now has the new address, and the old one gets its own copy.
     */
    public function emailChanged(Events\EmailChanged $event): void
    {
        $this->send($event->user, 'email_changed');
        $this->send(Notification::route('mail', $event->change->previous_value), 'email_changed');
    }

    /**
     * Only a change that applied ever gave the new address the account, so
     * there's nothing to tell it otherwise. That address may be whoever took
     * the account, so its copy leaves out the owner's device, IP and location.
     */
    public function emailChangeReverted(Events\EmailChangeReverted $event): void
    {
        $this->send($event->user, 'email_change_reverted');

        if ($event->change->applied_at !== null) {
            $this->send(Notification::route('mail', $event->change->value), 'email_change_reverted', describeRequest: false);
        }
    }

    /**
     * @param  array<string, string|int>  $with  what this notice has beyond when, device, IP and location
     */
    protected function send(Authenticatable|AnonymousNotifiable $user, string $type, array $with = [], bool $describeRequest = true, bool $addressProven = false): void
    {
        // One the app turned off asks nothing of the request, so it can't
        // cost a locator's lookup.
        if (! $this->keyring->hasNotification($type)) {
            return;
        }

        // A model without Notifiable (say, staff that sign in through
        // another guard) has nowhere to send it, so it's skipped rather than
        // failing the request or the queued job.
        if (! method_exists($user, 'routeNotificationFor')) {
            return;
        }

        // An address nobody has verified may be anyone's: whoever registered
        // typed it. It hears about the account once it's proved to be theirs.
        if (! $addressProven && $user instanceof MustVerifyEmail && ! $user->hasVerifiedEmail()) {
            return;
        }

        // A few of each kind, however often the event comes. The security
        // log still has every one.
        // Asked for here, not when the app boots and subscribes this class:
        // the rate limiter's cache store may not be registered by then.
        if (app(Throttle::class)->notifying($type, $this->recipient($user)) !== null) {
            return;
        }

        // The current request, not one captured at boot (Octane).
        $request = request();

        $notification = $this->keyring->notification($type, [
            'when' => now()->toDayDateTimeString(),
            'at' => now(),
            ...$describeRequest ? [
                'device' => $this->clean($this->keyring->describeDevice($request->userAgent())),
                'ip' => $this->keyring->recordedIp($request),
                'location' => $this->locationOf($request),
            ] : [],
            ...array_map(fn (mixed $value) => is_string($value) ? $this->clean($value) : $value, $with),
        ]);

        if ($notification !== null) {
            Notification::send($user, $notification);
        }
    }

    /**
     * Where the locator placed the request, looked up once per request as
     * for its device, so a sign in asks no more than it did. A request
     * that wasn't located before, such as a password change, now is, for
     * a notice that's on. With no
     * locator, or one that failed (and was reported), it's unknown.
     *
     * Only the town, region and country the email names, as placePart()
     * keeps them: coordinates, and whatever else a locator returns, would
     * otherwise sit in the queue and in failed jobs.
     *
     * @return array<string, string>|null
     */
    protected function locationOf(Request $request): ?array
    {
        $location = [];

        foreach (Arr::only(Location::of($request) ?? [], ['city', 'region', 'country']) as $field => $value) {
            if (is_string($value) && ($value = $this->placePart($field, $value)) !== null) {
                $location[$field] = $value;
            }
        }

        // A location with no part known is no location, so a template can
        // check each part for null.
        return $location === [] ? null : $location;
    }

    /**
     * A part of a location as the email may show it, or null to leave it
     * out. A header locator's parts come from the request, so they're held
     * to what a place name looks like, the same in every port: one line,
     * without control or formatting characters (bar the zero-width joiners
     * some scripts need), and not blank. A country is a two-letter code, so
     * Cloudflare's "T1" for Tor, which names no place a reader would know,
     * is left out; the risk signals, which read the locator themselves,
     * still see it. A town or region is at most 64 characters, and nothing
     * a mail app might show as a link or an address: no "/", ":" or "@",
     * and no dot between letters or digits, as in a domain.
     */
    protected function placePart(string $field, string $value): ?string
    {
        $value = $this->clean((string) preg_replace('/[^\P{Cc}\t\n\x0B\f\r]|[^\P{Cf}\x{200C}\x{200D}]/u', '', mb_scrub($value)));

        $fits = $field === 'country'
            ? preg_match('/^[A-Za-z]{2}$/', $value) === 1
            : $value !== '' && mb_strlen($value) <= 64 && preg_match('#[/:@]|[\p{L}\p{N}_]\.[\p{L}\p{N}_]#u', $value) !== 1;

        return $fits ? $value : null;
    }

    /**
     * What the user calls the sign-in method a verification was of, such as
     * "Google (taylor@example.com)": the authenticator's name, the one a
     * factor that stores none gives the user, or else the factor's key.
     */
    protected function nameOf(Authenticatable&Model $user, Verification $verification): string
    {
        $keyring = $this->keyring->for($user);

        return ($keyring->find($verification->authenticator) ?? $keyring->of($verification->factor)->first())->name ?? $verification->factor;
    }

    /**
     * Who a notice is counted against: the account, or the bare address.
     */
    protected function recipient(Authenticatable|AnonymousNotifiable $user): string
    {
        return $user instanceof AnonymousNotifiable
            ? 'mail:'.Str::lower((string) ($user->routes['mail'] ?? ''))
            : $user::class.':'.$user->getAuthIdentifier();
    }

    /**
     * One capped line, whatever the app does with it: a key's name and a
     * user agent are whatever was sent.
     *
     * @return ($value is null ? null : string)
     */
    protected function clean(?string $value): ?string
    {
        return $value === null ? null : Str::squish(Str::limit(mb_scrub($value), 500));
    }
}
