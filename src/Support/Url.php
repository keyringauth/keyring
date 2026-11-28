<?php

declare(strict_types=1);

namespace Keyring\Support;

use DateTimeInterface;
use Illuminate\Http\Request;
use Illuminate\Routing\UrlGenerator;
use Keyring\Facades\Keyring;

/**
 * Links in emails are built from APP_URL (or Keyring::linkRootUsing()) and
 * nothing in the request that caused the email: not its Host header, and not
 * a forwarded prefix. A forged header can't redirect a reset link or end up
 * in what a signed link signs. Signed links sign only the path and query, so
 * routes check them with `signed:relative`.
 *
 * Where to come back to is checked against the request's own origin: its
 * scheme, host and port.
 */
final class Url
{
    /**
     * @param  array<string, mixed>  $parameters
     */
    public static function route(string $name, array $parameters = []): string
    {
        return Keyring::linkRoot().self::generator()->route($name, $parameters, absolute: false);
    }

    /**
     * A page of the app's own, from config: a full URL as it is, and a path
     * after the link root.
     */
    public static function page(string $url): string
    {
        return parse_url($url, PHP_URL_SCHEME) === null ? Keyring::linkRoot().'/'.ltrim($url, '/') : $url;
    }

    /**
     * @param  array<string, mixed>  $parameters
     */
    public static function signed(string $name, DateTimeInterface $expires, array $parameters = []): string
    {
        return Keyring::linkRoot().self::generator()->temporarySignedRoute($name, $expires, $parameters, absolute: false);
    }

    /**
     * Whether a URL is on the origin of this request: the same scheme, host
     * and port, followed by nothing, a path or a query. Anything else is
     * another site, including a lookalike host (localhost.evil.example) and
     * userinfo before another host (localhost@evil.example).
     */
    public static function isOwnOrigin(Request $request, string $url): bool
    {
        $root = $request->getSchemeAndHttpHost();

        return $url === $root || str_starts_with($url, $root.'/') || str_starts_with($url, $root.'?');
    }

    /**
     * The page url.intended says to come back to, as a full URL, or null.
     * Laravel keeps any Referer there for a guest's request that isn't a
     * plain page visit (a HEAD, a form post, JSON), whatever site it names,
     * so only a URL on this request's origin, or a path on it, counts. A
     * page anywhere else is dropped from the session. Pulled, it's used up
     * as Laravel's redirect()->intended() uses it.
     */
    public static function intended(Request $request, bool $pull = false): ?string
    {
        $session = $request->session();
        $url = $pull ? $session->pull('url.intended') : $session->get('url.intended');

        if (! is_string($url)) {
            $session->forget('url.intended');

            return null;
        }

        // A path, such as an app's own setIntendedUrl('/billing'), but not
        // //host or /\host, which browsers take for another host.
        if (preg_match('#^/(?![/\\\\])#', $url) === 1) {
            return url()->to($url);
        }

        if (self::isOwnOrigin($request, $url)) {
            return $url;
        }

        $session->forget('url.intended');

        return null;
    }

    /**
     * Laravel's URL generator as it would be for a plain request to the link
     * root. The app's own builds a route's path on the current request, so
     * what a proxy header added to that request would come along.
     */
    protected static function generator(): UrlGenerator
    {
        return tap(clone app(UrlGenerator::class))->setRequest(Request::create(Keyring::linkRoot()));
    }
}
