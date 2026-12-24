<?php

declare(strict_types=1);

namespace Keyring\Http\Controllers;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Keyring\Changes\FreezeSkips;
use Keyring\Changes\PasswordChanges;
use Keyring\Changes\PasswordHolds;
use Keyring\Contracts\Responses\StatusResponse;
use Keyring\Contracts\UpdatesUserPasswords;
use Keyring\Enums\RefusalReason;
use Keyring\Exceptions\Refused;
use Keyring\Exceptions\SignInChangesFrozen;
use Keyring\Factors\Password;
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
     * and a session left open on a shared computer has one too. Not for one
     * that the account doesn't count on yet (UserKeyring::takesCurrentPassword()):
     * whoever set that may be somebody else, and its owner gets rid of it
     * here.
     */
    public function update(Request $request, UpdatesUserPasswords $updater, PasswordChanges $passwords, Sessions $sessions, PasswordHolds $holds, Detours $detours): StatusResponse
    {
        $user = $this->keyring->user();

        // Someone the app doesn't let have a password can't set one.
        abort_unless($this->keyring->allowsPassword($user), 404);

        // Decided once: looked at again where it's saved, a password that
        // counts from that second would count without having been typed.
        $takesCurrent = $this->takesCurrentPassword($user);

        // Keyring's own fields; the rest of the request is the action's.
        // Users who only sign in with passkeys have no password to type.
        Input::validate($request, [
            'sign_out_others' => ['sometimes', 'boolean'],
            'current_password' => Rule::when($takesCurrent, ['required', 'string']),
        ]);

        // A wrong one is a wrong proof, as a wrong password to add a
        // sign-in method is, so its JSON says why.
        if ($takesCurrent) {
            $this->ensureCurrentPassword($request, $user);
        }

        // Asked before the change, which lifts the hold.
        $held = $holds->holds($user);

        $passwords->change(
            $user,
            fn () => $updater->update($user, PasswordRules::normalizeInput(Input::all($request))),
            currentSession: $sessions->current($request)?->id,
            signOutOthers: $request->boolean('sign_out_others', true),
            // Only one that was checked. Without it, the new one isn't
            // established for a while.
            current: $takesCurrent && is_string($current = $request->input('current_password')) ? $current : null,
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

    /**
     * Remove the password, for someone who signs in another way: a passkey,
     * an identity provider or an emailed code. It takes the password typed
     * again where a change does, and only goes while what's left can still
     * sign in and meet the policy, and the account's sign-in methods aren't
     * frozen, unless a "proof" of an established method says so ("remove"
     * with "password" as its target, see FreezeSkips). Every other session
     * is signed out unless the user asks to keep them, and this one carries
     * on with a new ID.
     */
    public function destroy(Request $request, PasswordChanges $passwords, Sessions $sessions, FreezeSkips $skips): StatusResponse
    {
        $user = $this->keyring->user();

        abort_unless($this->keyring->hasPassword($user), 404);

        $takesCurrent = $this->takesCurrentPassword($user);

        Input::validate($request, [
            'sign_out_others' => ['sometimes', 'boolean'],
            'current_password' => Rule::when($takesCurrent, ['required', 'string']),
        ]);

        if ($takesCurrent) {
            $this->ensureCurrentPassword($request, $user);
        }

        $proved = $skips->proves($user, $request, 'remove', Password::KEY);

        try {
            $passwords->remove(
                $user,
                currentSession: $sessions->current($request)?->id,
                signOutOthers: $request->boolean('sign_out_others', true),
                request: $request,
                then: fn () => $sessions->rotate($request),
                proved: $proved,
            );
        } catch (SignInChangesFrozen $e) {
            throw $e->skippableWith($skips->factors($user, $request));
        }

        return $this->status('password-removed');
    }

    protected function takesCurrentPassword(Authenticatable&Model $user): bool
    {
        return $this->keyring->hasPassword($user) && $this->keyring->for($user)->takesCurrentPassword();
    }

    /**
     * @throws ValidationException
     */
    protected function ensureCurrentPassword(Request $request, Authenticatable&Model $user): void
    {
        if (Validator::make(Input::all($request), ['current_password' => new CurrentPassword($user)])->fails()) {
            throw Refused::because(RefusalReason::InvalidProof, ['current_password' => __('validation.current_password')]);
        }
    }
}
