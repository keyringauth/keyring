<?php

declare(strict_types=1);

namespace Keyring\Http\Responses;

use Illuminate\Http\Request;
use Keyring\Sessions\ReplacedSessions;
use Keyring\Support\Url;
use Symfony\Component\HttpFoundation\Response;

trait ChoosesFormat
{
    /**
     * Inertia requests get redirects like normal page visits. Plain XHR and
     * API clients get JSON.
     */
    protected function wantsJson(Request $request): bool
    {
        return $request->expectsJson() && ! $request->hasHeader('X-Inertia');
    }

    /**
     * Where to come back to once signed in or confirmed: a page visit comes
     * back to itself, anything else to the page it came from. The Referer
     * header is the caller's to set, so a page off the app's own origins
     * (Url::isOwnOrigin()) is swapped for home.
     */
    protected function intendedUrl(Request $request): string
    {
        if ($request->isMethod('GET') && ! $request->expectsJson()) {
            return $request->fullUrl();
        }

        $previous = url()->previous();

        return Url::isOwnOrigin($request, $previous) ? $previous : url()->to(config('keyring.home'));
    }

    /**
     * What Inertia answers with a full page visit to the URL, rather than
     * swapping the next page into the app already running.
     */
    protected function loadInFull(string $url): Response
    {
        return new Response(status: Response::HTTP_CONFLICT, headers: ['X-Inertia-Location' => $url]);
    }

    /**
     * Have the browser drop what it cached and stored for the site, as on
     * sign out. Not "cookies": that would also clear the device cookie and
     * make the next sign in look like a new device.
     *
     * @template T of Response
     *
     * @param  T  $response
     * @return T
     */
    protected function clearSiteData(Response $response): Response
    {
        $response->headers->set('Clear-Site-Data', '"cache", "storage"');

        return $response;
    }

    /**
     * Have the browser drop what it stored for the site, but not its HTTP
     * cache, on an answer that moves it to a new session: starting or
     * ending an impersonation. Chromium holds an answer with "cache" back,
     * its new session cookie too, until the cache is cleared, which takes
     * seconds on a well-used profile, and every request sent meanwhile
     * carries the session ID just replaced. Keyring's own answers are sent
     * with no-store, so there's little cached to hide.
     *
     * @template T of Response
     *
     * @param  T  $response
     * @return T
     */
    protected function clearSiteStorage(Response $response): Response
    {
        $response->headers->set('Clear-Site-Data', '"storage"');

        return $response;
    }

    /**
     * Clear the site's data on a signed-out answer: what the browser cached
     * and stored, or only what it stored when another of its requests
     * hands it the session it goes on with (ReplacedSessions::LEFT), as
     * when that one ended an impersonation first. This answer signs nothing
     * out then, so it mustn't be held back as one with "cache" is.
     *
     * @template T of Response
     *
     * @param  T  $response
     * @return T
     */
    protected function clearSiteDataOnSignOut(Request $request, Response $response): Response
    {
        return $request->attributes->get(ReplacedSessions::LEFT) === true ? $this->clearSiteStorage($response) : $this->clearSiteData($response);
    }
}
