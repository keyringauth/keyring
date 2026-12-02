<?php

declare(strict_types=1);

use Symfony\Component\HttpFoundation\Response as SymfonyResponse;
use Symfony\Component\HttpFoundation\ResponseHeaderBag;

// The test case throws deprecations; the lowest-dependencies run hands them
// all to Laravel instead.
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
