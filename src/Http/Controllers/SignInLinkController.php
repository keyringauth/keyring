<?php

declare(strict_types=1);

namespace Keyring\Http\Controllers;

use Illuminate\Http\Request;
use Keyring\Enums\Purpose;
use Keyring\Events\LinkRefused;
use Keyring\Factors\EmailCode;
use Keyring\KeyringManager;
use Keyring\Login\AttemptStore;
use Keyring\Login\EmailSignIns;
use Keyring\Support\Input;

/**
 * The page a sign-in link from an email code's email opens. Opening it
 * changes nothing, so a mail scanner that follows the link signs nobody in
 * and uses nothing up.
 *
 * In the browser whose sign in the link was sent for, the page's button
 * posts the code, which finishes it as typing the code would. Anywhere else
 * (another browser, the mail app's own, a phone, a scanner) the page asks
 * for the code from the email to be typed where the sign in started: nobody
 * can approve a sign in from somewhere else, such as one started by someone
 * who has the password. Nor is the code in the page there, as scanners keep
 * what they open; whoever opened the link has the email it's in.
 */
class SignInLinkController
{
    public function __construct(
        protected KeyringManager $keyring,
    ) {}

    public function __invoke(Request $request): mixed
    {
        $factor = $this->keyring->factor(EmailCode::KEY);
        assert($factor instanceof EmailCode); // RequireSignInLinks let the request in

        $link = $factor->openLink(Input::text($request, 'token'));

        if ($link === null) {
            LinkRefused::dispatch('sign_in_link', 'token');
        }

        // A sign in by email (EmailCode::asSignIn()) waits on its code as a
        // sign in's next step does.
        $attempt = app(AttemptStore::class)->current(Purpose::Login)?->id;
        $attempt ??= app(EmailSignIns::class)->current()['id'] ?? null;

        // A browser that has started signing in again holds a newer attempt,
        // which the link's code can't finish, so for it the link has ended
        // rather than asking for a code that would only use up a guess.
        $works = $link !== null && $link['code'] !== null && in_array($attempt, [null, $link['attempt']], true);
        $sameBrowser = $works && $attempt === $link['attempt'];

        return $this->keyring->render('sign-in-link', [
            'code' => $sameBrowser ? $link['code'] : null,
            'sameBrowser' => $sameBrowser,
            'url' => $sameBrowser ? route('keyring.login.link.store', absolute: false) : null,
            'expiresAt' => $works ? date(DATE_ATOM, $link['expiresAt']) : null,
        ]);
    }
}
