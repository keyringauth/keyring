<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Keyring\Contracts\LocatesIps;
use Keyring\Devices\HeaderLocator;
use Keyring\Devices\Location;
use Keyring\Testing\FakeLocator;

/**
 * Trust the proxy at 127.0.0.1, where Request::create() sends from, for
 * the rest of the test.
 */
function trustingTheProxy(): void
{
    Request::setTrustedProxies(['127.0.0.1'], Request::HEADER_X_FORWARDED_FOR);
}

afterEach(function () {
    Request::setTrustedProxies([], Request::HEADER_X_FORWARDED_FOR);
});

it('reads the headers it is told to, skipping unknowns', function () {
    trustingTheProxy();
    $request = Request::create('/', server: ['HTTP_X_COUNTRY' => 'GB', 'HTTP_X_LAT' => '51.5', 'HTTP_CF_IPCOUNTRY' => 'XX']);

    expect(new HeaderLocator(['country' => 'X-Country', 'latitude' => 'X-Lat'])->locate($request))->toBe(['country' => 'GB', 'latitude' => 51.5])
        ->and(new HeaderLocator()->locate($request))->toBeNull();
});

it('places nothing from a request that didn\'t come through a trusted proxy', function () {
    $request = Request::create('/', server: ['HTTP_CF_IPCOUNTRY' => 'GB', 'HTTP_CF_IPCITY' => 'Leeds']);

    expect(new HeaderLocator()->locate($request))->toBeNull();

    trustingTheProxy();

    expect(new HeaderLocator()->locate($request))->toBe(['country' => 'GB', 'city' => 'Leeds'])
        ->and(new HeaderLocator()->locate(Request::create('/', server: ['REMOTE_ADDR' => '203.0.113.9', 'HTTP_CF_IPCOUNTRY' => 'GB'])))->toBeNull();
});

it('locates each request once, however many times it is asked', function () {
    $locator = new class implements LocatesIps
    {
        public int $calls = 0;

        public function locate(Request $request): array
        {
            $this->calls++;

            return ['country' => 'GB'];
        }
    };
    app()->instance(LocatesIps::class, $locator);
    $request = Request::create('/');

    Location::of($request);
    expect(Location::of($request))->toBe(['country' => 'GB'])
        ->and($locator->calls)->toBe(1);
});

it('places every request where a fake locator says, in turn or at random', function () {
    $leeds = ['city' => 'Leeds', 'country' => 'GB', 'latitude' => 53.8, 'longitude' => -1.55];
    $request = Request::create('/');

    $one = new FakeLocator($leeds);
    $several = new FakeLocator($leeds, ['country' => 'BR']);
    $random = new FakeLocator($leeds, ['country' => 'BR'])->randomly();

    expect([$one->locate($request), $one->locate($request)])->toBe([$leeds, $leeds])
        ->and([$several->locate($request), $several->locate($request), $several->locate($request)])->toBe([$leeds, ['country' => 'BR'], $leeds])
        ->and(collect(range(1, 64))->map(fn () => $random->locate($request)['country'])->unique()->sort()->values()->all())->toBe(['BR', 'GB']);
});

it('reads a fake locator\'s locations from text', function () {
    expect(FakeLocator::fromString(' city = Leeds , country=GB, latitude=53.8,longitude=-1.55 ;; country=BR; ')->locate(Request::create('/')))
        ->toBe(['city' => 'Leeds', 'country' => 'GB', 'latitude' => 53.8, 'longitude' => -1.55]);

    $locator = FakeLocator::fromString('country=GB;region=Bahia,country=BR');
    $locator->locate(Request::create('/'));

    expect($locator->locate(Request::create('/')))->toBe(['region' => 'Bahia', 'country' => 'BR']);
});

it('says what is wrong with a fake locator\'s locations', function (Closure $make, string $message) {
    expect($make)->toThrow(InvalidArgumentException::class, $message);
})->with([
    'none' => [fn () => new FakeLocator, 'needs at least one location'],
    'nothing in the text' => [fn () => FakeLocator::fromString(' ; '), 'needs at least one location'],
    'no country' => [fn () => new FakeLocator(['city' => 'Leeds']), 'needs a country'],
    'an empty country' => [fn () => FakeLocator::fromString('city=Leeds,country'), 'needs a country'],
    'an unknown field' => [fn () => FakeLocator::fromString('country=GB,town=Leeds'), 'can\'t have town. It takes: city, region, country, latitude, longitude.'],
    'a coordinate that isn\'t a number' => [fn () => FakeLocator::fromString('country=GB,latitude=north,longitude=0'), 'latitude must be a number, not [north]'],
    'a field twice' => [fn () => FakeLocator::fromString('country=GB,country=BR'), 'has country twice, in [country=GB,country=BR]. Separate locations with a semicolon.'],
    'a latitude alone' => [fn () => FakeLocator::fromString('country=GB,latitude=53.8'), 'needs both a latitude and a longitude, or neither'],
    'a longitude alone' => [fn () => new FakeLocator(['country' => 'GB', 'longitude' => -1.55]), 'needs both a latitude and a longitude, or neither'],
]);

it('asks the configured locator outside local and testing, whoever binds a fake one', function (string $environment) {
    trustingTheProxy();
    $locator = new FakeLocator(['country' => 'GB']);
    $request = Request::create('/', server: ['HTTP_CF_IPCOUNTRY' => 'BR']);
    app()->detectEnvironment(fn () => $environment);

    expect($locator->locate($request))->toBeNull();

    config(['keyring.devices.locator' => HeaderLocator::class]);

    expect($locator->locate($request))->toBe(['country' => 'BR']);

    app()->detectEnvironment(fn () => 'testing');

    expect($locator->locate($request))->toBe(['country' => 'GB']);
})->with(['production', 'Production', 'prod', 'staging', 'preview', '']);

it('places requests in local and testing, however APP_ENV is spelled', function (string $environment) {
    app()->detectEnvironment(fn () => $environment);

    expect(new FakeLocator(['country' => 'GB'])->locate(Request::create('/')))->toBe(['country' => 'GB']);
})->with(['local', 'Local', 'testing', 'TESTING']);

it('refuses, to be reported, when the configured locator outside local and testing is a fake one too', function () {
    app()->detectEnvironment(fn () => 'staging');
    config(['keyring.devices.locator' => DefaultFakeLocator::class]);

    new FakeLocator(['country' => 'GB'])->locate(Request::create('/'));
})->throws(LogicException::class, 'A FakeLocator is bound outside the local and testing environments');

class DefaultFakeLocator extends FakeLocator
{
    public function __construct()
    {
        parent::__construct(['country' => 'GB']);
    }
}
