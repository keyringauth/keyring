<?php

declare(strict_types=1);

use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Session\Middleware\AuthenticateSession;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Facades\Route;
use Illuminate\View\Middleware\ShareErrorsFromSession;
use Keyring\Features;
use Keyring\Http\Controllers\AuthenticatedSessionController;
use Keyring\Http\Controllers\AuthenticatorController;
use Keyring\Http\Controllers\ChallengeController;
use Keyring\Http\Controllers\DeviceController;
use Keyring\Http\Controllers\EmailChangeController;
use Keyring\Http\Controllers\EmailSignInController;
use Keyring\Http\Controllers\EmailVerificationController;
use Keyring\Http\Controllers\ImpersonationController;
use Keyring\Http\Controllers\PasswordController;
use Keyring\Http\Controllers\PasswordResetController;
use Keyring\Http\Controllers\RegisteredUserController;
use Keyring\Http\Controllers\SessionController;
use Keyring\Http\Controllers\SignInLinkController;
use Keyring\Http\Controllers\SingleSignOnController;
use Keyring\Http\Middleware\AuthenticateSession as KeyringAuthenticateSession;
use Keyring\Http\Middleware\ConfirmChange;
use Keyring\Http\Middleware\RequireEmailSignIn;
use Keyring\Http\Middleware\RequirePasswordChange;
use Keyring\Http\Middleware\RequirePasswords;
use Keyring\Http\Middleware\RequireSignInLinks;
use Keyring\Http\Middleware\StepUpToImpersonate;
use Keyring\Http\Middleware\ValidatePostedSignature;
use Keyring\Support\ChangesMiddleware;

$guard = config('keyring.guard');

// Single sign-on's routes are only there once a provider is configured, so
// an app without one keeps any /auth/... routes of its own.
$sso = is_array(config('keyring.sso.providers')) && config('keyring.sso.providers') !== [];

// The POST routes only take the providers configured, by name, so a POST
// route of the app's own under /auth/{name}/, such as one for a provider it
// signs in with some other way, isn't caught by Keyring's first.
$configured = $sso ? implode('|', array_filter(array_map(strval(...), array_keys(array_filter(config('keyring.sso.providers'), is_array(...)))), fn (string $name) => preg_match('/^[A-Za-z0-9_-]+$/D', $name) === 1)) : '';
$configured = $configured === '' ? '(?!)' : $configured;

// Routes that read and then write Keyring's session state (pending logins,
// code guesses, WebAuthn challenges, and the challenge pages and passkey
// options that save them) call block() to take the session lock, so
// parallel requests can't each spend the same state or write back a stale
// copy of it. One that waited for a sign in to replace the session doesn't
// save it at all (see ReplacedSessions).
//
// So do the routes that keep this session while signing others out, or
// give it a new ID after a change (a password, an email address, signing
// out everywhere else): two of them sent with one session ID, a stolen
// copy's and the owner's say, run one after the other, and the second
// finds the session the first replaced already gone, rather than both
// changing the same session at once.

// The limiters keyed on the user ("keyring" and "keyring-session-changes")
// go through keyring.throttle, which runs where it's listed: after the
// session is accepted and the route's other checks. Laravel's throttle
// middleware is sorted ahead of those, so a "remember me" cookie of a
// session the owner ended could use up the owner's limit with requests
// that are then signed out. The limiters keyed on the address keep it.

// One challenge controller serves signing in and step-up alike.
$challenge = function () {
    Route::get('/{factor?}', [ChallengeController::class, 'show'])->block()->name('challenge');
    Route::post('/{factor}', [ChallengeController::class, 'verify'])->block()->name('verify');
    Route::post('/{factor}/send', [ChallengeController::class, 'send'])->block()->name('send');
};

Route::middleware('guest:'.$guard)->group(function () use ($challenge, $sso) {
    if (Features::enabled(Features::registration())) {
        Route::get('/register', [RegisteredUserController::class, 'create'])->name('register');
        Route::post('/register', [RegisteredUserController::class, 'store'])->middleware('keyring.throttle')->name('register.store');
    }

    // A 404 while the app has no password factor (RequirePasswords).
    if (Features::enabled(Features::resetPasswords())) {
        Route::middleware(RequirePasswords::class)->group(function () {
            Route::get('/forgot-password', [PasswordResetController::class, 'create'])->name('password.request');
            Route::post('/forgot-password', [PasswordResetController::class, 'store'])->middleware('keyring.throttle')->name('password.email');
            Route::get('/reset-password/{token}', [PasswordResetController::class, 'edit'])->name('password.reset');
            Route::post('/reset-password', [PasswordResetController::class, 'update'])->middleware('keyring.throttle')->name('password.update');
        });
    }

    Route::get('/login', [AuthenticatedSessionController::class, 'create'])->name('login');
    Route::post('/login', [AuthenticatedSessionController::class, 'store'])->block()->name('login.store');

    Route::prefix('/login/challenge')->name('keyring.login.')->group($challenge);

    // The button on the page a sign-in link opens (EmailCode::withLink()):
    // the code, verified as typing it would be. Its own route, so it's sent
    // with the headers of the page an emailed link opens.
    Route::post('/login/challenge/email-code/link', [ChallengeController::class, 'verify'])
        ->defaults('factor', 'email-code')
        ->middleware(RequireSignInLinks::class)
        ->block()
        ->name('keyring.login.link.store');

    // Sign in with a code emailed to the address (EmailCode::asSignIn()):
    // ask for one, then type it. A 404 unless the factor signs in. Ahead of
    // /login/{factor}, which would take the second.
    Route::middleware(RequireEmailSignIn::class)->group(function () {
        Route::post('/login/email-code/send', [EmailSignInController::class, 'send'])->middleware('keyring.throttle')->block()->name('keyring.login.email.send');
        Route::post('/login/email-code', [EmailSignInController::class, 'store'])->block()->name('keyring.login.email');
    });

    // Sign in with another primary factor, like a passkey: /login/passkey
    Route::get('/login/{factor}/options', [AuthenticatedSessionController::class, 'options'])
        ->where('factor', '(?!challenge$)[a-z0-9-]+')
        ->middleware('throttle:keyring-login-options')
        ->block()
        ->name('keyring.login.options');
    Route::post('/login/{factor}', [AuthenticatedSessionController::class, 'store'])
        ->where('factor', '(?!challenge$)[a-z0-9-]+')
        ->block()
        ->name('keyring.login.factor');

    // Sign in with an identity provider from keyring.sso.providers. These
    // answer 404 until the SingleSignOn factor is registered.
    if ($sso) {
        Route::get('/auth/{provider}/redirect', [SingleSignOnController::class, 'redirect'])
            ->where('provider', '[A-Za-z0-9_-]+')
            ->middleware('throttle:keyring-login-options')
            ->block()
            ->name('keyring.sso.redirect');
    }
});

Route::middleware('auth:'.$guard)->group(function () use ($challenge, $sso) {
    // A browser impersonating someone can't prove anything as them, nor
    // change how they sign in (keyring.not-impersonating).
    Route::prefix('/confirm')->middleware('keyring.not-impersonating')->name('keyring.confirm.')->group($challenge);

    // Confirm a step-up by signing in again at the provider of a link the
    // confirm page offers. Its callback is the one signing in uses.
    if ($sso) {
        Route::get('/confirm/sso/redirect', [SingleSignOnController::class, 'reauthenticate'])
            ->middleware(['keyring.not-impersonating', 'throttle:keyring-login-options'])
            ->block()
            ->name('keyring.sso.confirm');
    }

    // Changing how someone signs in needs a recent verification. The
    // refusal goes in the same list: a second middleware() call would
    // replace it rather than add to it.
    Route::middleware(['keyring.not-impersonating', ...ChangesMiddleware::toChange()])->group(function () {
        if (Features::enabled(Features::manageAuthenticators())) {
            Route::prefix('/user/authenticators')->name('keyring.authenticators.')->group(function () {
                Route::post('/{factor}', [AuthenticatorController::class, 'store'])->block()->name('store');
                Route::post('/{factor}/confirm', [AuthenticatorController::class, 'confirm'])->middleware('keyring.throttle')->block()->name('confirm');
                Route::post('/{factor}/proof-options', [AuthenticatorController::class, 'proofOptions'])->middleware('keyring.throttle')->block()->name('proof-options');
                Route::patch('/{authenticator}', [AuthenticatorController::class, 'update'])->block()->name('update');
            });
        }

        if (Features::enabled(Features::emailChanges())) {
            Route::post('/user/email', [EmailChangeController::class, 'store'])->middleware('keyring.throttle')->name('keyring.email.store');
        }
    });

    // What only ends something takes less (ChangesMiddleware::toTakeAway()):
    // an owner has to be able to, whatever somebody else may have added.
    Route::middleware(['keyring.not-impersonating', ConfirmChange::class.':ending'])->group(function () {
        // Sessions are kept whatever the features, so ending them is always there.
        Route::delete('/user/sessions', [SessionController::class, 'destroyOthers'])->middleware('keyring.throttle:keyring-session-changes')->block()->name('keyring.sessions.destroy-others');
        // Only something shaped like a handle gets as far as being looked for
        // or logged. A registry ID isn't.
        Route::delete('/user/sessions/{session}', [SessionController::class, 'destroy'])->where('session', '[0-9a-f]{64}')->name('keyring.sessions.destroy');

        if (Features::enabled(Features::devices())) {
            Route::delete('/user/devices', [DeviceController::class, 'destroyOthers'])->middleware('keyring.throttle:keyring-session-changes')->block()->name('keyring.devices.destroy-others');
            Route::delete('/user/devices/{device}', [DeviceController::class, 'destroy'])->name('keyring.devices.destroy');
        }

        // Any session may have asked for it, so a copy of one mustn't be
        // all it takes to keep the owner from another address.
        if (Features::enabled(Features::emailChanges())) {
            Route::delete('/user/email', [EmailChangeController::class, 'destroy'])->name('keyring.email.destroy');
        }
    });

    // Where that depends on what it's about, ConfirmChange picks between
    // the two: a sign-in method or a password that's new goes like a
    // session does.
    Route::middleware('keyring.not-impersonating')->group(function () {
        if (Features::enabled(Features::manageAuthenticators())) {
            Route::delete('/user/authenticators/{authenticator}', [AuthenticatorController::class, 'destroy'])->middleware([ConfirmChange::class.':authenticator', 'keyring.throttle'])->block()->name('keyring.authenticators.destroy');
        }

        if (Features::enabled(Features::updatePasswords())) {
            Route::middleware([RequirePasswords::class, ConfirmChange::class.':password'])->group(function () {
                Route::put('/user/password', [PasswordController::class, 'update'])->middleware('keyring.throttle:keyring-session-changes')->block()->name('user-password.update');
                Route::delete('/user/password', [PasswordController::class, 'destroy'])->middleware('keyring.throttle:keyring-session-changes')->block()->name('user-password.destroy');
            });
        }
    });

    Route::get('/user/sessions', [SessionController::class, 'index'])->name('keyring.sessions.index');

    if (Features::enabled(Features::devices())) {
        Route::get('/user/devices', [DeviceController::class, 'index'])->name('keyring.devices.index');
    }

    if (Features::enabled(Features::emailChanges())) {
        Route::get('/user/email', [EmailChangeController::class, 'show'])->name('keyring.email.show');
    }

    // The verification link is an emailed link like the ones below: its GET
    // shows a page, and the page's button posts the link's signature. The
    // GET is further down, since the link is often opened signed out.
    // Following it, and sending another, are the user's to do, so both are
    // refused while impersonating.
    if (Features::enabled(Features::emailVerification())) {
        Route::get('/email/verify', [EmailVerificationController::class, 'notice'])->name('verification.notice');
        Route::post('/email/verify/{id}/{hash}', [EmailVerificationController::class, 'verify'])->middleware(['keyring.not-impersonating', 'keyring.throttle', ValidatePostedSignature::class])->name('verification.verify.store');
        Route::post('/email/verification-notification', [EmailVerificationController::class, 'send'])->middleware(['keyring.not-impersonating', 'keyring.throttle'])->name('verification.send');
    }

    // Signing in as another user takes what impersonation.middleware asks,
    // by default two factors proved in the last 15 minutes, and isn't
    // offered to a browser that's impersonating already. A bearer request
    // skips the step-up, to be refused as bearer rather than asked to
    // confirm first (StepUpToImpersonate). Stopping is for anyone who is.
    if (Features::enabled(Features::impersonation())) {
        Route::post('/impersonate/{user}', [ImpersonationController::class, 'store'])
            ->middleware(['keyring.not-impersonating', StepUpToImpersonate::class, 'keyring.throttle'])
            ->block()
            ->name('keyring.impersonation.store');
        Route::match(['POST', 'DELETE'], '/impersonate', [ImpersonationController::class, 'destroy'])->block()->name('keyring.impersonation.destroy');
    }

    Route::post('/logout', [AuthenticatedSessionController::class, 'destroy'])->name('logout');
});

// Where an identity provider sends the user back to, to sign in, to link an
// account and to confirm a step-up, so each provider has one redirect URI to
// register. What it's for decides who may finish it, so the controller gives
// it the guest or signed-in middleware (and the changes_middleware for a
// link) itself.
if ($sso) {
    Route::get('/auth/{provider}/callback', [SingleSignOnController::class, 'callback'])
        ->where('provider', '[A-Za-z0-9_-]+')
        ->block()
        ->name('keyring.sso.callback');

    // Where a provider that posts back (Apple, with response_mode=form_post)
    // sends the user. The POST comes from the provider's site, without the
    // session cookie, so the session isn't started: a new session's cookie
    // would replace the browser's. Nor is the CSRF token asked for, which
    // only a page of the app's own could send. The cookie the sign in was
    // started with ties the POST to the browser instead (CallbackBindings).
    Route::post('/auth/{provider}/callback', [SingleSignOnController::class, 'hold'])
        ->where('provider', $configured)
        ->withoutMiddleware([StartSession::class, ShareErrorsFromSession::class, PreventRequestForgery::class, AuthenticateSession::class, KeyringAuthenticateSession::class, RequirePasswordChange::class])
        ->middleware('throttle:keyring-login-options')
        ->name('keyring.sso.hold');

    // Where a provider sends its server-to-server notifications (Apple's,
    // when a user stops using it with the app, deletes their account or
    // turns their relay address off or on). They come from the provider's
    // servers, so without the session or the CSRF token, and each is a
    // JWT the provider signed.
    Route::post('/auth/{provider}/notifications', [SingleSignOnController::class, 'notify'])
        ->where('provider', $configured)
        ->withoutMiddleware([StartSession::class, ShareErrorsFromSession::class, PreventRequestForgery::class, AuthenticateSession::class, KeyringAuthenticateSession::class, RequirePasswordChange::class])
        ->middleware('throttle:keyring-provider-notifications')
        ->name('keyring.sso.notifications');
}

// The link in a verification email, for whoever opens it. A browser that
// isn't signed in is sent to sign in by the controller, which remembers the
// link first where an unverified account can only sign in after following it.
if (Features::enabled(Features::emailVerification())) {
    Route::get('/email/verify/{id}/{hash}', [EmailVerificationController::class, 'page'])->middleware(['keyring.signed:relative', 'throttle:keyring-pages'])->name('verification.verify');
}

// Emailed links. GET only shows a page with a button and the POST acts, so a
// mail scanner that opens a link changes nothing. The link's token or
// signature is in its URL, and the page posts it in the body, so the request
// that acts doesn't put it in a URL a second time. keyring.signed is
// Laravel's signed middleware, which also logs the links it refuses. The
// pages have a looser limit of their own, so opening them doesn't use up
// the few tries their buttons get.
if (Features::enabled(Features::emailChanges())) {
    Route::get('/email-changes/{change}/confirm/{token}', [EmailChangeController::class, 'page'])->middleware('throttle:keyring-pages')->name('keyring.email.confirm');
    Route::post('/email-changes/{change}/confirm', [EmailChangeController::class, 'confirm'])->middleware('keyring.throttle')->block()->name('keyring.email.confirm.store');
    Route::get('/email-changes/{change}/revert/{token}', [EmailChangeController::class, 'page'])->middleware('throttle:keyring-pages')->name('keyring.email.revert');
    Route::post('/email-changes/{change}/revert', [EmailChangeController::class, 'revert'])->middleware('keyring.throttle')->name('keyring.email.revert.store');
}

if (Features::enabled(Features::devices())) {
    Route::get('/devices/{device}/report', [DeviceController::class, 'page'])->middleware(['keyring.signed:relative', 'throttle:keyring-pages'])->name('keyring.devices.report');
    Route::post('/devices/{device}/report', [DeviceController::class, 'report'])->middleware(['keyring.throttle', ValidatePostedSignature::class])->name('keyring.devices.report.store');
}

// The link in an email code's email, when the factor sends one (an emailed
// link like those above, its button posting the code to
// keyring.login.link.store). For anyone who opens it, signed in or not: the
// page shows the code to type, unless this browser holds the sign in it was
// sent for.
Route::get('/login/challenge/email-code/link', SignInLinkController::class)->middleware([RequireSignInLinks::class, 'throttle:keyring-pages'])->name('keyring.login.link');
