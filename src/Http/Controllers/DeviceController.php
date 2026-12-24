<?php

declare(strict_types=1);

namespace Keyring\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Keyring\Contracts\Responses\StatusResponse;
use Keyring\Devices\DeviceManager;
use Keyring\Enums\SessionEndReason;
use Keyring\Http\Controllers\Concerns\RespondsWithStatus;
use Keyring\KeyringManager;
use Keyring\Login\SignIn;
use Keyring\Sessions\Sessions;
use Keyring\Support\Input;

/**
 * Where the user is signed in, and signing devices out.
 */
class DeviceController
{
    use RespondsWithStatus;

    public function __construct(
        protected KeyringManager $keyring,
        protected DeviceManager $devices,
        protected Sessions $sessions,
    ) {}

    public function index(Request $request): JsonResponse
    {
        return new JsonResponse(['devices' => $this->devices->list($request, $this->keyring->user())]);
    }

    /**
     * Sign one device out. Signing out this one ends this session too, and
     * so does signing out one this session was on before
     * "remember me" moved it to this browser (Sessions::revokeDevice()).
     */
    public function destroy(Request $request, SignIn $signIn, string $device): StatusResponse
    {
        $device = $this->keyring->deviceModel()::query()->ownedBy($this->keyring->user())->active()->find($device)
            ?? $this->keyring->deviceModel()::refuse($this->keyring->user(), $device);
        $current = $this->devices->find($request, $this->keyring->user())?->is($device);

        $this->devices->revoke($device);

        // Not while impersonating, though the route refuses that: signing
        // out would empty the session holding the impersonator's parked
        // one, where the session middleware sends them back instead.
        $ended = ! $this->keyring->impersonating($request)
            && $this->sessions->latest($this->sessions->current($request))?->revokedAt !== null;

        if ($current || $ended) {
            $this->sessions->because(SessionEndReason::DeviceRevoked, fn () => $signIn->out($request));

            return $this->status('device-revoked', redirect: route('login'));
        }

        // Revoking a device changes the user's remember token.
        $this->sessions->renewRecaller($request);

        return $this->status('device-revoked');
    }

    /**
     * Sign out everywhere except here.
     */
    public function destroyOthers(Request $request): StatusResponse
    {
        $this->sessions->signOutOthers($request, $this->keyring->user());

        return $this->status('sessions-revoked');
    }

    /**
     * The page the signed "this wasn't me" link opens. It changes nothing.
     * Its button posts the link's signature in the body, to the same path
     * without it (ValidatePostedSignature).
     */
    public function page(Request $request, string $device): mixed
    {
        $device = $this->keyring->deviceModel()::query()->findOrFail($device);

        return $this->keyring->render('device-report', [
            'device' => $device->description(),
            'url' => Str::before($request->getRequestUri(), '?'),
            'expires' => Input::text($request, 'expires'),
            'signature' => Input::text($request, 'signature'),
        ]);
    }

    /**
     * Sign the reported device out.
     */
    public function report(string $device): StatusResponse
    {
        $device = $this->keyring->deviceModel()::query()->findOrFail($device);

        if (! $device->isRevoked()) {
            $this->devices->revoke($device, reported: true);
        }

        return $this->status('device-reported', redirect: route('login'));
    }
}
