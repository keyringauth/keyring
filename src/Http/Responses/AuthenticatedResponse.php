<?php

declare(strict_types=1);

namespace Keyring\Http\Responses;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Keyring\Contracts\Responses\AuthenticatedResponse as AuthenticatedResponseContract;
use Keyring\Login\SignIn;
use Keyring\Support\Url;

class AuthenticatedResponse implements AuthenticatedResponseContract
{
    use ChoosesFormat;

    public function toResponse($request)
    {
        $redirect = Url::redirectToIntended($request, config('keyring.home'));

        return $this->wantsJson($request)
            ? new JsonResponse(Arr::whereNotNull([
                'status' => 'authenticated',
                'redirect' => $redirect->getTargetUrl(),
                'alerts' => $this->alerts($request),
            ]))
            : $redirect;
    }

    /**
     * The "was this you?" alerts of the sign in this request completed, or
     * null when it didn't complete one (a step-up).
     *
     * @return list<array{type: string, factor: string|null, at: string, ip: string|null}>|null
     */
    protected function alerts(Request $request): ?array
    {
        /** @var list<array{type: string, factor: string|null, at: string, ip: string|null}>|null */
        return $request->attributes->get(SignIn::ALERTS);
    }
}
