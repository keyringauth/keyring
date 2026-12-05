<?php

declare(strict_types=1);

namespace Keyring\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use Keyring\Changes\PasswordChanges;
use Keyring\Changes\PasswordHolds;
use Keyring\Contracts\Responses\StatusResponse;
use Keyring\Contracts\UpdatesUserPasswords;
use Keyring\Enums\RefusalReason;
use Keyring\Exceptions\Refused;
use Keyring\Http\Controllers\Concerns\RespondsWithStatus;
use Keyring\KeyringManager;
use Keyring\Login\Detours;
use Keyring\Rules\CurrentPassword;
use Keyring\Sessions\Sessions;
use Keyring\Support\Input;
use Keyring\Support\PasswordRules;

class PasswordController
{
    use RespondsWithStatus;

    public function __construct(
        protected KeyringManager $keyring,
    ) {}

    /**
     * Change the password through the app's UpdatesUserPasswords action.
     * Keyring asks for the current password itself, so that doesn't rest on
     * what the app's action checks: a fresh verification can be a passkey,
     * and a session left open on a shared computer has one too.
     */
    public function update(Request $request, UpdatesUserPasswords $updater, PasswordChanges $passwords, Sessions $sessions, PasswordHolds $holds, Detours $detours): StatusResponse
    {
        $user = $this->keyring->user();

        // Keyring's own fields; the rest of the request is the action's.
        // Users who only sign in with passkeys have no password to type.
        Input::validate($request, [
            'sign_out_others' => ['sometimes', 'boolean'],
            'current_password' => Rule::when(filled($user->getAuthPassword()), ['required', 'string']),
        ]);

        // A wrong one is a wrong proof, as a wrong password to add a
        // sign-in method is, so its JSON says why.
        if (filled($user->getAuthPassword()) && Validator::make(Input::all($request), ['current_password' => new CurrentPassword($user)])->fails()) {
            throw Refused::because(RefusalReason::InvalidProof, ['current_password' => __('validation.current_password')]);
        }

        // Asked before the change, which lifts the hold.
        $held = $holds->holds($user);

        $passwords->change(
            $user,
            fn () => $updater->update($user, PasswordRules::normalizeInput(Input::all($request))),
            currentSession: $sessions->current($request)?->id,
            signOutOthers: $request->boolean('sign_out_others', true),
            // Only one that was checked: an account with no password has none.
            current: filled($user->getAuthPassword()) && is_string($current = $request->input('current_password')) ? $current : null,
            request: $request,
            // So a password a hold was placed over is refused before the
            // action saves it.
            new: is_string($new = Input::get($request, 'password')) ? $new : null,
            // Once the password has changed, whatever fails after it, a
            // PasswordChanged listener say: the session moves on from the
            // record the sign-out kept, so a copy of its cookie doesn't stay
            // signed in there.
            then: fn () => $sessions->rotate($request),
        );

        // Held, they carry on to where they were going when it stopped
        // them. A change they chose leaves them where they are, and drops
        // whatever an earlier hold saved.
        $continue = $detours->pull($request, Detours::PASSWORD_CHANGE);

        return $this->status('password-updated', redirect: $held ? $continue : null);
    }
}
