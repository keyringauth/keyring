<?php

declare(strict_types=1);

namespace Keyring\Devices;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection as EloquentCollection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Str;
use JsonException;
use Keyring\Enums\SessionEndReason;
use Keyring\Events\DeviceRevoked;
use Keyring\Features;
use Keyring\KeyringManager;
use Keyring\Models\Device;
use Keyring\Sessions\RegisteredSession;
use Keyring\Sessions\Sessions;
use Keyring\Support\Cookies;
use Keyring\Support\Duration;
use Keyring\Support\Throttle;
use Throwable;

/**
 * Recognises devices by a long-lived, httpOnly cookie (stored hashed), with
 * Features::devices(). Without it, no device is ever recorded or found.
 */
class DeviceManager
{
    public function __construct(
        protected Sessions $sessions,
        protected KeyringManager $keyring,
    ) {}

    /**
     * The user's device for this browser, if it's been seen before.
     */
    public function find(Request $request, Authenticatable&Model $user): ?Device
    {
        return $this->forBrowser($request)->first(fn (Device $device) => $device->authenticatable()->is($user));
    }

    /**
     * Every account's device for this browser. The cookie is shared by
     * everyone who signs in on it, so there can be more than one.
     *
     * @return EloquentCollection<int, Device>
     */
    public function forBrowser(Request $request): EloquentCollection
    {
        $token = Features::enabled(Features::devices()) ? $this->token($request) ?? $this->earlierToken($request) : null;

        return $token === null ? new EloquentCollection : $this->keyring->deviceModel()::query()
            ->withToken($token)
            ->active()
            ->get();
    }

    /**
     * Record a sign in from this browser and return its device, or null when
     * the feature is off. One the account hasn't used before was just
     * created, so $device->wasRecentlyCreated says whether it's new.
     *
     * A sign in that proved a second factor gives the browser a new cookie,
     * and only one of those may mark the device trusted.
     *
     * Only a sign in that proved something ($proved) makes room for a new
     * device under "devices.limit". One that proved nothing, a "remember
     * me" cookie coming back, never signs another device out: on an account
     * already at the limit, a browser it hasn't used gets no device (null).
     */
    public function signIn(Request $request, Authenticatable&Model $user, bool $provedSecondFactor = false, bool $trust = false, bool $proved = true): ?Device
    {
        if (! Features::enabled(Features::devices())) {
            if ($proved) {
                $this->rememberBrowser($request, $user);
            }

            return null;
        }

        $device = $this->find($request, $user);

        if ($device === null) {
            if (! $proved && $this->atLimit($user)) {
                return null;
            }

            $device = $this->newDevice($request, $user);
        }

        $device->fill([
            'name' => $this->keyring->describeDevice($request->userAgent()),
            'user_agent' => UserAgent::from($request),
            'ip' => $this->keyring->recordedIp($request),
            'location' => Location::of($request) ?? $device->location,
            'last_seen_at' => now(),
        ]);

        // A new device has just been given a token nobody else has seen.
        if ($provedSecondFactor && $device->exists) {
            $this->rotateToken($request, $device);
        } elseif ($device->exists && ($earlier = $this->earlierToken($request)) !== null) {
            // Found by the cookie from before the app was served over HTTPS:
            // the browser gets its token back under today's name.
            $this->queueCookie($request, $earlier);
        }

        if ($provedSecondFactor && $trust && ($for = config('keyring.devices.trust_for')) !== null) {
            $device->trusted_until = Duration::fromNow($for);
        }

        $device->save();

        if ($device->wasRecentlyCreated && $proved) {
            $this->forgetOldest($user, $device);
        }

        return $device;
    }

    /**
     * Whether the account already has "devices.limit" devices, or more.
     */
    protected function atLimit(Authenticatable&Model $user): bool
    {
        return ($limit = config('keyring.devices.limit')) !== null
            && $this->keyring->deviceModel()::query()->ownedBy($user)->active()->count() >= (int) $limit;
    }

    /**
     * Keep an account to "devices.limit" devices: a new one beyond that
     * takes the place of whichever was seen longest ago, which is signed
     * out and forgotten. Every sign in from a browser without the cookie
     * makes a device, so without a limit one account could fill the table,
     * and its own devices page, just by signing in.
     */
    protected function forgetOldest(Authenticatable&Model $user, Device $new): void
    {
        if (($limit = config('keyring.devices.limit')) === null) {
            return;
        }

        // Every one past the limit, should it have been lowered: skip()
        // needs a take() on some databases, so the rest are simply named.
        $oldest = $this->keyring->deviceModel()::query()
            ->ownedBy($user)
            ->active()
            ->whereKeyNot($new->getKey())
            ->latest('last_seen_at')
            ->latest('id')
            ->skip(max(0, (int) $limit - 1))
            ->take(PHP_INT_MAX)
            ->pluck('id');

        foreach ($oldest as $id) {
            $this->sessions->because(SessionEndReason::DeviceLimit, fn () => $this->sessions->revokeDevice($user, $id));
        }

        $this->keyring->deviceModel()::query()->whereKey($oldest->all())->delete();
    }

    /**
     * An unsaved device for a browser the account hasn't used before, with
     * its cookie queued.
     */
    protected function newDevice(Request $request, Authenticatable&Model $user): Device
    {
        $device = new ($this->keyring->deviceModel())(['first_seen_at' => now()]);
        $device->authenticatable()->associate($user);

        // Always a token of its own making. The browser may hold one
        // already, another account's that has signed in on it, and it may
        // hold one that was put there: the server can't tell which. Taking
        // it would let whoever placed it be recognised as this account's
        // browser from their own. So the account never takes a value the
        // browser sent, and the accounts already on the browser move to the
        // new one with it.
        $this->rotateToken($request, $device);

        return $device;
    }

    /**
     * Sign the device out everywhere and stop trusting it, whatever state
     * its account is in: a deactivated one may be restored. A session that
     * signed in on it and was moved off since, by a "remember me" cookie
     * brought back without the device's cookie, ends as well
     * (Sessions::revokeDevice()).
     */
    public function revoke(Device $device, bool $reported = false): void
    {
        $device->forceFill(['revoked_at' => now(), 'trusted_until' => null])->save();

        if ($user = $device->owner()) {
            // The token is cycled even when the registry fails part way, so
            // no "remember me" cookie brings a session on the device back.
            // The registry's failure is the one thrown, so a deadlock still
            // reaches a transaction of the app's that would retry it.
            try {
                $this->sessions->because($reported ? SessionEndReason::DeviceReported : SessionEndReason::DeviceRevoked, fn () => $this->sessions->revokeDevice($user, $device->id, signedInThere: true));
            } catch (Throwable $e) {
                rescue(fn () => $this->sessions->cycleRememberToken($user));

                throw $e;
            }

            $this->sessions->cycleRememberToken($user);

            DeviceRevoked::dispatch($user, $device, $reported);
        }
    }

    /**
     * The user's devices with their active sessions, for a "where you're
     * signed in" page.
     *
     * @return Collection<int, array{id: string, name: ?string, description: string, ip: ?string, location: ?array<string, mixed>, lastActiveAt: ?string, trusted: bool, current: bool, sessions: int}>
     */
    public function list(Request $request, Authenticatable&Model $user): Collection
    {
        $current = $this->find($request, $user)?->id;
        $sessions = $this->sessions->active($user)->groupBy(fn (RegisteredSession $session) => $session->deviceId ?? '');

        return $this->query($user)
            ->active()
            ->orderByDesc('last_seen_at')
            ->get()
            ->map(fn (Device $device) => [
                'id' => $device->id,
                'name' => $device->name,
                'description' => $device->description(),
                'ip' => $device->ip,
                'location' => $device->location,
                'lastActiveAt' => $device->last_seen_at?->toIso8601String(),
                'trusted' => $device->isTrusted(),
                'current' => $device->id === $current,
                'sessions' => count($sessions->get($device->id, [])),
            ]);
    }

    public function token(Request $request): ?string
    {
        return $this->tokenFrom($request->cookie($this->cookie()));
    }

    /**
     * The token of the cookie this browser was given before the app was
     * served over HTTPS, when that is the one it still holds. It finds the
     * devices that have it, and is never the token of a new one.
     */
    protected function earlierToken(Request $request): ?string
    {
        return $this->tokenFrom(Cookies::earlier($request, $this->cookie()));
    }

    protected function tokenFrom(mixed $value): ?string
    {
        return is_string($value) && strlen($value) === 40 ? $value : null;
    }

    /**
     * "devices.cookie", or known_device with the prefix the app's setup
     * allows: __Host-known_device over HTTPS. Named for what it does and not
     * for Keyring, so the cookie doesn't tell anyone what the app runs.
     */
    public function cookie(): string
    {
        return Cookies::name(config('keyring.devices.cookie'), 'known_device');
    }

    /**
     * The cookie that, with devices off, says the browser finished a sign
     * in to an account: known_browser, with the prefix the app's setup
     * allows. With devices on, the device cookie says it instead.
     */
    public function browserCookie(): string
    {
        return Cookies::name(null, 'known_browser');
    }

    /**
     * Whether the browser holds the proof, given it as a sign in to the user
     * finished (rememberBrowser()), that it signed in to them after their
     * browsers were last forgotten ($since, 0 for never: see
     * Throttle::forgetBrowsers()). It's encrypted with the app's key and
     * names the account, so it can't be made or moved to another, and only
     * a sign in that got past every step the account asks for is given one.
     * For the rate limits, while devices are off: with them on, a known
     * device is the proof.
     */
    public function signedInBefore(Request $request, Authenticatable&Model $user, int $since): bool
    {
        $value = $request->cookie($cookie = $this->browserCookie()) ?? Cookies::earlier($request, $cookie);

        try {
            $proof = is_string($value) ? json_decode(Crypt::decryptString($value), true, flags: JSON_THROW_ON_ERROR) : null;
        } catch (DecryptException|JsonException) {
            return false;
        }

        return is_array($proof)
            && ($proof['account'] ?? null) === Throttle::account($user)
            && is_int($at = $proof['at'] ?? null)
            && ($since === 0 || $at > $since);
    }

    /**
     * Give the browser proof that it finished a sign in to the user, now,
     * where there's no device to say so: see signedInBefore(). It lasts as
     * long as a device cookie does.
     */
    protected function rememberBrowser(Request $request, Authenticatable&Model $user): void
    {
        $proof = Crypt::encryptString(json_encode(['account' => Throttle::account($user), 'at' => now()->getTimestamp()], JSON_THROW_ON_ERROR));

        Cookies::queue($request, $this->browserCookie(), $proof, minutes: intdiv(Duration::seconds(config('keyring.devices.cookie_lifetime')), 60));
    }

    /**
     * Neither a new device, nor trust, nor a proven second factor may rest on
     * a token the browser could have been handed, so each issues a new one.
     * Everyone signed in on this browser moves to it together, or the cookie
     * would stop matching their devices. A value no account has moves
     * nobody.
     */
    protected function rotateToken(Request $request, Device $device): void
    {
        $token = Str::random(40);
        $hash = $this->keyring->deviceModel()::hashToken($token);

        if (($presented = $this->token($request) ?? $this->earlierToken($request)) !== null) {
            $this->keyring->deviceModel()::query()->withToken($presented)->active()->update(['token_hash' => $hash]);
        }

        $device->token_hash = $hash;

        $this->queueCookie($request, $token);
    }

    protected function queueCookie(Request $request, #[\SensitiveParameter] string $token): void
    {
        Cookies::queue($request, $this->cookie(), $token, minutes: intdiv(Duration::seconds(config('keyring.devices.cookie_lifetime')), 60));
    }

    /**
     * @return Builder<Device>
     */
    protected function query(Authenticatable&Model $user): Builder
    {
        return $this->keyring->deviceModel()::query()->ownedBy($user);
    }
}
