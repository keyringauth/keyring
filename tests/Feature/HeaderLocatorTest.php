<?php

declare(strict_types=1);

use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Illuminate\Testing\TestResponse;
use Keyring\Devices\HeaderLocator;
use Keyring\Notifications\NewDevice;

beforeEach(function () {
    Notification::fake();
    config(['keyring.devices.locator' => HeaderLocator::class]);
    TrustProxies::at('10.0.0.1');
    $this->user = taylor();
});

afterEach(function () {
    TrustProxies::flushState();
});

function signInWithLocationHeadersFrom(string $peer): TestResponse
{
    return test()->withServerVariables(['REMOTE_ADDR' => $peer])
        ->withHeaders(['X-Forwarded-For' => '198.51.100.7', 'CF-IPCountry' => 'BR', 'CF-IPCity' => 'Recife'])
        ->post('/login', ['email' => 'taylor@example.com', 'password' => 'password']);
}

// Anyone can send the location headers and X-Forwarded-For, so a request
// that didn't come through a trusted proxy is placed nowhere, at the
// address that connected, all the way through a real sign-in.
it('places a sign-in from a peer that isn\'t a trusted proxy nowhere, whatever headers it sends', function () {
    signInWithLocationHeadersFrom('203.0.113.9')->assertRedirect('/dashboard');

    $device = $this->user->devices()->sole();
    expect($device->location)->toBeNull()
        ->and($device->ip)->toBe('203.0.113.9')
        ->and(DB::table('keyring_sessions')->pluck('ip')->all())->toBe(['203.0.113.9']);
    Notification::assertSentTo($this->user, NewDevice::class, fn (NewDevice $notice) => $notice->location === null && $notice->ip === '203.0.113.9');
});

it('places a sign-in that came through a trusted proxy from its headers', function () {
    signInWithLocationHeadersFrom('10.0.0.1')->assertRedirect('/dashboard');

    $device = $this->user->devices()->sole();
    expect($device->location)->toEqual(['country' => 'BR', 'city' => 'Recife'])
        ->and($device->ip)->toBe('198.51.100.7');
});
