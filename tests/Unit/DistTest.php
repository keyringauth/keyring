<?php

declare(strict_types=1);

use Symfony\Component\Process\Process;

// Composer installs what `git archive` packs, which is every tracked file
// .gitattributes doesn't mark export-ignore. This lists what an app needs, so
// a new file or directory fails here until it's ignored or added.

it('ships only what an app needs in the Composer package', function () {
    // The working tree's .gitattributes, so an edit counts before it's committed.
    $archive = new Process(['git', 'archive', '--format=tar', '--worktree-attributes', 'HEAD'], __DIR__.'/../..');
    $list = new Process(['tar', '-tf', '-'], input: $archive->mustRun()->getOutput());
    $paths = explode("\n", trim($list->mustRun()->getOutput()));

    $shipped = array_values(array_unique(array_map(fn (string $path) => explode('/', $path)[0], $paths)));
    sort($shipped);

    expect($shipped)->toBe([
        'CHANGELOG.md',
        'LICENSE.md',
        'README.md',
        'SECURITY.md',
        'UPGRADE.md',
        'composer.json',
        'config',
        'database',
        'lang',
        'resources',
        'routes',
        'src',
        'stubs',
    ]);
});
