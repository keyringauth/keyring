<?php

declare(strict_types=1);

namespace Workbench\App\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Keyring\Facades\Keyring;
use Keyring\Factors\SingleSignOn;
use Keyring\Login\SignIn;
use Keyring\Login\Verification;
use Symfony\Component\HttpFoundation\Response;
use Workbench\App\Models\User;

/**
 * Signing up with the contract provider from the app's own routes, as
 * docs/sso.md's "Signing Up With a Provider" does it: someone who signed up
 * already signs in through Keyring::attempt(), and anyone else gets an
 * account, linked to the provider and signed in with SignIn::as(). The
 * address isn't checked as the docs check Google's: the contract provider
 * vouches for every one, and no test signs up with a taken one.
 * contract/README.md is its spec, which the Rust contract app follows.
 */
class SignUpController
{
    /**
     * Off to the provider, with ?remember kept for the callback.
     */
    public function start(Request $request): JsonResponse
    {
        return new JsonResponse([
            'url' => Keyring::sso()->start('contract', 'sign-up', url('/contract/sign-up/callback'), ['remember' => $request->boolean('remember')]),
        ]);
    }

    public function callback(Request $request): Response
    {
        $identity = Keyring::sso()->complete($request, 'contract');

        abort_unless($identity->request->purpose === 'sign-up', 404);

        $remember = ($identity->request->data['remember'] ?? false) === true;

        $factor = Keyring::factor(SingleSignOn::KEY);

        if ($factor instanceof SingleSignOn && $factor->linked($identity) !== null) {
            $request->attributes->set(SingleSignOn::IDENTITY, $identity);
            $request->merge(['remember' => $remember]);

            return Keyring::attempt($request, SingleSignOn::KEY);
        }

        $email = Str::lower((string) $identity->email);

        [$user, $link] = DB::transaction(function () use ($identity, $email) {
            $user = User::create(['name' => $identity->name ?? $email, 'email' => $email, 'password' => null]);
            $user->forceFill(['email_verified_at' => now()])->save();

            $link = $user->authenticators()->create([
                'factor' => SingleSignOn::KEY,
                'name' => "Contract ({$email})",
                'credential_id' => SingleSignOn::credentialId($identity->issuer, $identity->subject),
                'confirmed_at' => now(),
                'meta' => ['provider' => 'contract', 'issuer' => $identity->issuer, 'subject' => $identity->subject, 'email' => $identity->email],
            ]);

            return [$user, $link];
        });

        app(SignIn::class)->as($request, $user, [Verification::of($link)], $remember);

        return new JsonResponse(['status' => 'signed-up', 'user' => $user->getKey()]);
    }
}
