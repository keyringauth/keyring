<?php

declare(strict_types=1);

use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

// The middleware docs/security.md gives for a host that names the visitor
// in a header of its own, such as Fly.io's Fly-Client-IP: it puts that
// address in X-Forwarded-For, leaving REMOTE_ADDR alone, so Laravel's
// trusted proxies read it and the request still knows it came over HTTPS.

final class ClientIpFromHost
{
    public function handle(Request $request, Closure $next): mixed
    {
        $ip = $request->headers->get('Fly-Client-IP');

        if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
            $request->headers->set('X-Forwarded-For', $ip);
        } else {
            // A request that came some other way keeps nothing a client
            // could have sent.
            $request->headers->remove('X-Forwarded-For');
        }

        return $next($request);
    }
}

beforeEach(function () {
    TrustProxies::flushState();

    Route::get('/whoami', fn (Request $request) => ['ip' => $request->ip(), 'secure' => $request->isSecure()])
        ->middleware([ClientIpFromHost::class, TrustProxies::class]);
});

afterEach(function () {
    TrustProxies::flushState();
});

it('gives the host\'s address as the request\'s, over https, whatever the client forwarded', function (string|array $trusted) {
    config(['trustedproxy.proxies' => $trusted]);

    $this->withServerVariables(['REMOTE_ADDR' => '10.0.0.10'])
        ->withHeaders([
            'Fly-Client-IP' => '203.0.113.7',
            'X-Forwarded-For' => '6.6.6.6, 203.0.113.7',
            'X-Forwarded-Proto' => 'https',
        ])
        ->getJson('/whoami')
        ->assertExactJson(['ip' => '203.0.113.7', 'secure' => true]);
})->with([
    'the proxy listed' => [['10.0.0.10']],
    'every proxy' => ['*'],
]);

it('drops what the client forwarded when the host\'s header isn\'t an address', function (array $headers) {
    config(['trustedproxy.proxies' => ['10.0.0.10']]);

    $this->withServerVariables(['REMOTE_ADDR' => '10.0.0.10'])
        ->withHeaders($headers + ['X-Forwarded-For' => '198.51.100.4'])
        ->getJson('/whoami')
        ->assertJsonPath('ip', '10.0.0.10');
})->with([
    'not an address' => [['Fly-Client-IP' => 'junk']],
    'missing' => [[]],
]);
