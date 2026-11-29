<?php

declare(strict_types=1);

namespace Keyring\Support;

use DateTimeInterface;
use Illuminate\Http\RedirectResponse;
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
 * Where to come back to is checked against the app's own origins: the
 * request's, APP_URL's and keyring.domain's.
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
     * Whether a URL is on one of the app's own origins: the same scheme,
     * host and port as this request, APP_URL, or the host Keyring's routes
     * are on (keyring.domain), followed by nothing, a path or a query. With Keyring's routes on a host of their own, a page of the
     * app's was left on another of these than the request that comes back
     * to it. Anything else is another site, including a lookalike host
     * (localhost.evil.example) and userinfo before another host
     * (localhost@evil.example).
     */
    public static function isOwnOrigin(Request $request, string $url): bool
    {
        return array_any(self::ownOrigins($request), fn (string $root) => $url === $root || str_starts_with($url, $root.'/') || str_starts_with($url, $root.'?'));
    }

    /**
     * The page url.intended says to come back to, as a full URL, or null
     * when there's none on the app's own origins (isOwnOrigin()) or no
     * session. The session is left as it is.
     *
     * Laravel keeps a guest's Referer there when it stops a form post or a
     * HEAD, whatever site that names, so a page anywhere else doesn't count.
     * A path counts, such as an app's own setIntendedUrl('/billing'), and is
     * made a full URL on this request's origin, as Laravel's
     * redirect()->intended() makes it.
     */
    public static function intended(Request $request): ?string
    {
        return $request->hasSession() ? self::ownPage($request, $request->session()->get('url.intended')) : null;
    }

    /**
     * As intended(), using url.intended up: it's forgotten whatever it was.
     */
    public static function pullIntended(Request $request): ?string
    {
        return $request->hasSession() ? self::ownPage($request, $request->session()->pull('url.intended')) : null;
    }

    /**
     * Laravel's redirect()->intended($default), only going on to a page on
     * the app's own origins: see intended().
     */
    public static function redirectToIntended(Request $request, string $default = '/'): RedirectResponse
    {
        return redirect()->to(self::pullIntended($request) ?? $default);
    }

    /**
     * An intended URL as a full URL on the app's own origins, or null.
     */
    protected static function ownPage(Request $request, mixed $url): ?string
    {
        // Not one with a control character (tab, CR, LF, any other C0, DEL),
        // which browsers drop or the Location header can't carry.
        if (! is_string($url) || preg_match('/[\x00-\x1f\x7f]/', $url) === 1) {
            return null;
        }

        // A path, but not //host or /\host, which browsers take for another
        // host. Or one without the leading slash, as setIntendedUrl('billing')
        // leaves, when nothing before its first slash could be a scheme.
        if (preg_match('#^/(?![/\\\\])#', $url) === 1 || preg_match('#^[^/\\\\:?\#]+(?:[/?\#]|$)#', $url) === 1) {
            return url()->to('/'.ltrim($url, '/'));
        }

        return self::isOwnOrigin($request, $url) ? $url : null;
    }

    /**
     * The origins isOwnOrigin() accepts: the request's, APP_URL's and the
     * keyring.domain host's. Not the link root's, which isn't taken as the
     * app's just because emailed links start there: with
     * Keyring::linkRootUsing() it can be any site's. When APP_URL is a
     * frontend's origin, that frontend's pages are counted through APP_URL
     * itself.
     *
     * @return list<string>
     */
    protected static function ownOrigins(Request $request): array
    {
        $domain = config('keyring.domain');
        // Laravel matches a route's domain on the host alone, so a port is
        // ignored. Anything that isn't a plain host, such as one with
        // {parameters}, userinfo, a path or a fragment, names no single host
        // and counts for none.
        $domain = is_string($domain) ? preg_replace('#^https?://#i', '', $domain) : null;
        $routes = is_string($domain) && preg_match('/^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(?::\d{1,5})?$/i', $domain, $host) === 1
            ? $request->getScheme().'://'.$host[1].':'.$request->getPort()
            : null;

        return array_values(array_filter([
            $request->getSchemeAndHttpHost(),
            self::originOf(config('app.url')),
            self::originOf($routes),
        ]));
    }

    /**
     * A URL's scheme, host and port, as getSchemeAndHttpHost() gives them:
     * lowercase, and without the scheme's default port.
     */
    protected static function originOf(mixed $url): ?string
    {
        $parts = is_string($url) ? parse_url($url) : false;

        if ($parts === false || ! isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        $scheme = strtolower($parts['scheme']);
        $port = $parts['port'] ?? null;
        $default = ['http' => 80, 'https' => 443][$scheme] ?? null;

        return $scheme.'://'.strtolower($parts['host']).($port === null || $port === $default ? '' : ':'.$port);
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
