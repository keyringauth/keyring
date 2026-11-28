<?php

declare(strict_types=1);

use Illuminate\Http\Response;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;
use Symfony\Component\HttpFoundation\ResponseHeaderBag;

// The test case throws deprecations, except ones Laravel causes in Symfony.
// The lowest-dependencies run hands them all to Laravel instead.
beforeEach(function () {
    if (getenv('KEYRING_TEST_LOWEST')) {
        $this->markTestSkipped('Deprecations are not thrown on the oldest dependencies.');
    }
});

it('throws a deprecation raised by test or keyring code', function () {
    trigger_error('Something old', E_USER_DEPRECATED);
})->throws(ErrorException::class, 'Something old');

it('throws a deprecation raised in symfony when keyring or a test used the deprecated part', function () {
    $response = new SymfonyResponse;

    $response->headers = new ResponseHeaderBag;
})->throws(ErrorException::class, 'Directly setting property "headers"');

it('lets through a deprecation laravel causes in symfony', function () {
    // Laravel 13.44.1 sets the header bag of a response directly, which
    // Symfony 8.1 deprecated. Once Laravel stops, this passes either way.
    expect(new Response('Hello')->getContent())->toBe('Hello');
});
