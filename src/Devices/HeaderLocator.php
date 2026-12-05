<?php

declare(strict_types=1);

namespace Keyring\Devices;

use Illuminate\Http\Request;
use Keyring\Contracts\LocatesIps;

/**
 * Reads the location headers a proxy adds (Cloudflare's by default), and
 * only from a request that came through one of the app's trusted proxies
 * (Laravel's TrustProxies): anyone can send these headers, so a request
 * from anywhere else is placed nowhere. Even then, only trust them when
 * requests can't reach your app without going through the proxy, and when
 * the proxy sets them itself rather than passing on what a client sent.
 * Without such headers, locations are simply unknown.
 *
 * Set "devices.locator" to this class, and for another proxy's headers
 * bind it with your own map:
 *
 *     $this->app->bind(HeaderLocator::class, fn () => new HeaderLocator(['country' => 'X-Country-Code']));
 */
class HeaderLocator implements LocatesIps
{
    /**
     * @param  array<string, string>  $headers  location field => header name
     */
    public function __construct(
        protected array $headers = [
            'country' => 'CF-IPCountry',
            'region' => 'CF-Region',
            'city' => 'CF-IPCity',
            'latitude' => 'CF-IPLatitude',
            'longitude' => 'CF-IPLongitude',
        ],
    ) {}

    public function locate(Request $request): ?array
    {
        if (! $request->isFromTrustedProxy()) {
            return null;
        }

        $location = [];

        foreach ($this->headers as $field => $header) {
            $value = $request->header($header);

            // "XX" is Cloudflare's "unknown".
            if (! in_array($value, [null, '', 'XX'], true)) {
                $location[$field] = in_array($field, ['latitude', 'longitude'], true) ? (float) $value : $value;
            }
        }

        return $location === [] ? null : $location;
    }
}
