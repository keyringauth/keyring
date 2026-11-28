<?php

declare(strict_types=1);

use Illuminate\Http\Response;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;
use Symfony\Component\HttpFoundation\ResponseHeaderBag;

// The test case throws deprecations, except the headers one Laravel causes in Symfony.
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

it('lets through the headers deprecation laravel causes in symfony', function () {
    expect(new Response('Hello')->getContent())->toBe('Hello');
});

// Fails once Laravel stops setting the header bag directly: then remove the
// withoutDeprecationHandling() override in tests/TestCase.php and this test.
it('still sees laravel raise the headers deprecation, remove the workaround when it stops', function () {
    $raised = [];

    $previous = set_error_handler(function (int $level, string $message) use (&$raised): bool {
        $raised[] = $message;

        return true;
    }, E_USER_DEPRECATED);

    try {
        new Response('Hello');
    } finally {
        restore_error_handler();
    }

    expect(implode("\n", $raised))->toContain('Directly setting property "headers"');
});
