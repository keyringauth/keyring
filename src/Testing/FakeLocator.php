<?php

declare(strict_types=1);

namespace Keyring\Testing;

use Illuminate\Http\Request;
use InvalidArgumentException;
use Keyring\Contracts\LocatesIps;
use LogicException;

/**
 * Places every request where you say, for tests and local development,
 * where no real locator knows anything. Given several places, it takes
 * them in turn, one for each request Keyring locates (at most once per
 * request, and only when something needs a location), or at random after
 * randomly().
 *
 *     $this->app->instance(LocatesIps::class, new FakeLocator(['city' => 'Leeds', 'country' => 'GB']));
 *     $this->app->instance(LocatesIps::class, new FakeLocator(['country' => 'GB'], ['country' => 'BR']));
 *     FakeLocator::fromString('city=Leeds,country=GB;country=BR')->randomly();
 *
 * Never bind it in production: anyone would be wherever it says, and the
 * location risk signals would mean nothing. It only places requests in the
 * local and testing environments. Anywhere else, production, staging or
 * an APP_ENV spelled another way, it asks the locator "devices.locator"
 * names instead, whoever bound it, as FakeVerifyFactor checks for real in
 * production.
 */
class FakeLocator implements LocatesIps
{
    protected const array FIELDS = ['city', 'region', 'country', 'latitude', 'longitude'];

    /** @var non-empty-list<array<string, string|float>> */
    protected array $locations;

    protected int $next = 0;

    protected bool $random = false;

    /**
     * @param  array<string, string|float>  ...$locations  each with a country, and any of city, region, latitude and longitude
     */
    public function __construct(array ...$locations)
    {
        if ($locations === []) {
            throw new InvalidArgumentException('A FakeLocator needs at least one location, such as [\'country\' => \'GB\'].');
        }

        $this->locations = array_map(function (array $location) {
            if ($unknown = array_diff(array_keys($location), self::FIELDS)) {
                throw new InvalidArgumentException('A FakeLocator location can\'t have '.implode(', ', $unknown).'. It takes: '.implode(', ', self::FIELDS).'.');
            }

            if (! is_string($location['country'] ?? null) || $location['country'] === '') {
                throw new InvalidArgumentException('Each FakeLocator location needs a country, such as [\'country\' => \'GB\'].');
            }

            if (isset($location['latitude']) !== isset($location['longitude'])) {
                throw new InvalidArgumentException('A FakeLocator location needs both a latitude and a longitude, or neither.');
            }

            foreach (['latitude', 'longitude'] as $coordinate) {
                if (isset($location[$coordinate])) {
                    $location[$coordinate] = is_numeric($location[$coordinate])
                        ? (float) $location[$coordinate]
                        : throw new InvalidArgumentException("A FakeLocator {$coordinate} must be a number, not [{$location[$coordinate]}].");
                }
            }

            return $location;
        }, array_values($locations));
    }

    /**
     * Locations from text, for an env value: "field=value" pairs split by
     * commas, and locations by semicolons. "city=Leeds,country=GB;country=BR"
     * is Leeds, and somewhere in Brazil.
     */
    public static function fromString(string $locations): self
    {
        return new self(...array_map(function (string $location) {
            $fields = [];

            foreach (array_filter(array_map(trim(...), explode(',', $location))) as $pair) {
                [$field, $value] = array_map(trim(...), explode('=', $pair, 2)) + [1 => ''];

                // A comma for a semicolon would otherwise keep only the last.
                $fields[$field] = array_key_exists($field, $fields)
                    ? throw new InvalidArgumentException("A FakeLocator location has {$field} twice, in [{$location}]. Separate locations with a semicolon.")
                    : $value;
            }

            return $fields;
        }, array_values(array_filter(array_map(trim(...), explode(';', $locations))))));
    }

    /**
     * Pick one of the locations at random for each request Keyring locates,
     * rather than in turn. A local app starts afresh for each request, so this is the way
     * to move between places there.
     */
    public function randomly(): static
    {
        $this->random = true;

        return $this;
    }

    /**
     * @return array<string, string|float>|null
     */
    public function locate(Request $request): ?array
    {
        if (! self::allowedIn((string) app()->environment())) {
            return $this->realLocator()->locate($request);
        }

        if ($this->random) {
            return $this->locations[array_rand($this->locations)];
        }

        return $this->locations[$this->next++ % count($this->locations)];
    }

    /**
     * Whether a fake may place requests in the environment: only local and
     * testing, in any case, so a production that's spelled "prod" or
     * "Production" fails closed.
     */
    protected static function allowedIn(string $environment): bool
    {
        return in_array(strtolower($environment), ['local', 'testing'], true);
    }

    /**
     * The locator "devices.locator" names, which every environment but
     * local and testing uses in place of this one, so the location signals keep working. A FakeLocator
     * there would only stand in for itself, so that throws, and
     * Location::of() reports it.
     */
    protected function realLocator(): LocatesIps
    {
        $locator = app(config()->string('keyring.devices.locator'));

        if (! $locator instanceof LocatesIps || $locator instanceof self) {
            throw new LogicException('A FakeLocator is bound outside the local and testing environments, where it asks the locator "devices.locator" names, and that is no real locator. Set devices.locator to one, and only bind FakeLocator in local and testing.');
        }

        return $locator;
    }
}
