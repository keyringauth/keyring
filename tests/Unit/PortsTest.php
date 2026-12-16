<?php

declare(strict_types=1);

// The Go port in go/ and the Rust one in rust/ keep their own copies of what
// they share with the package: its list of common passwords, and a twin of
// each of its migrations under the same name. These keep the copies in step
// from here, so a change to the package fails its own suite, which runs on
// every pull request, rather than only the ports' suites, which CI runs only
// when a pull request touches the ports.

it('keeps each port\'s copy of the common passwords the same as the package\'s', function (string $copy) {
    $root = __DIR__.'/../..';

    expect(file_get_contents("{$root}/{$copy}/common.txt"))->toBe(
        file_get_contents("{$root}/resources/passwords/common.txt"),
        "resources/passwords/common.txt and {$copy}/common.txt differ: copy the package's file over the port's",
    );
})->with([
    'go' => 'go/keyring/resources/passwords',
    'rust' => 'rust/laravel-keyring/resources/passwords',
]);

it('gives every migration a twin of the same name in each port', function (string $port, string $extension, array $own) {
    // Only files with a migration's name count, so a port's helpers beside
    // them, such as migrations.go, are left out.
    $names = fn (string $pattern, string $extension) => preg_grep('/^\d{4}_\d\d_\d\d_\d{6}_/', array_map(
        fn (string $path) => basename($path, $extension),
        glob(__DIR__."/../../{$pattern}") ?: [],
    ));

    $package = array_values($names('database/migrations/*.php', '.php'));
    $twins = array_diff($names("{$port}/*{$extension}", $extension), $own);

    expect($package)->not->toBeEmpty()
        ->and(array_values(array_diff($package, $twins)))->toBe([], "These migrations have no twin in {$port}: port each under the same name")
        ->and(array_values(array_diff($twins, $package)))->toBe([], "{$port} has these migrations the package hasn't: remove them from the port, or add them to its own here");
})->with([
    // The Go port has one of its own: Laravel's password_reset_tokens, which
    // a PHP application has from Laravel's first migration and a Laravel for
    // Go one doesn't.
    'go' => ['go/keyring/migrations', '.go', ['2026_12_03_000001_create_password_reset_tokens_table_if_missing']],
    'rust' => ['rust/laravel-keyring/database/migrations', '.rs', []],
]);

it('keeps the browser package and the rust crate at the same version', function () {
    $root = __DIR__.'/../..';

    $packageJson = json_decode((string) file_get_contents("{$root}/js/package.json"), true, 512, JSON_THROW_ON_ERROR);
    $jsVersion = is_array($packageJson) ? ($packageJson['version'] ?? null) : null;

    $cargoToml = (string) file_get_contents("{$root}/rust/laravel-keyring/Cargo.toml");
    // Read version specifically from the [package] table, before the next [...] section.
    $packageSection = preg_match('/^\[package\]\R(.*?)(?=^\[|\z)/ms', $cargoToml, $section) ? $section[1] : '';
    $rustVersion = preg_match('/^version\s*=\s*"([^"]+)"/m', $packageSection, $match) ? $match[1] : null;

    expect($jsVersion)->toBeString()->not->toBeEmpty()
        ->and($rustVersion)->toBeString()->not->toBeEmpty()
        ->and($rustVersion)->toBe(
            $jsVersion,
            'js/package.json and rust/laravel-keyring/Cargo.toml have different versions: keep both ports at the same version',
        );
});
