<?php

declare(strict_types=1);

namespace Keyring\Http\Responses;

use Illuminate\Http\JsonResponse;
use Keyring\Contracts\Responses\SignInToVerifyResponse as SignInToVerifyResponseContract;
use Keyring\Facades\Keyring;

class SignInToVerifyResponse implements SignInToVerifyResponseContract
{
    use ChoosesFormat;

    /**
     * To the login page, as the auth middleware would send them, with the
     * status flashed for it. A JSON request is told so in its 401 instead,
     * as on a session Keyring ended: a frontend Laravel doesn't serve may
     * make another request before it loads the login page, which would use
     * the flash up, or load that page as JSON and show the status twice.
     * Only a page visit, Inertia's included, flashes it. The link is
     * remembered as where to go back to, unless a header the caller sets
     * points elsewhere.
     */
    public function toResponse($request)
    {
        if ($this->wantsJson($request)) {
            return new JsonResponse([
                'status' => 'sign-in-to-verify',
                'message' => Keyring::statusMessage('sign-in-to-verify'),
                'page' => 'login',
                'redirect' => route('login'),
            ], 401);
        }

        redirect()->setIntendedUrl($this->intendedUrl($request));

        return redirect(route('login'))->with('status', 'sign-in-to-verify');
    }
}
