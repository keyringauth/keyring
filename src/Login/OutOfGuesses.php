<?php

declare(strict_types=1);

namespace Keyring\Login;

use RuntimeException;

/**
 * An email sign-in whose address, or that address's account, has had as
 * many guesses as its codes could take (Throttle::guessingSignIn()). Thrown
 * from inside the timebox the code is checked in, so the answer takes as
 * long with an account as without, and answered as running out of guesses.
 *
 * @internal
 */
final class OutOfGuesses extends RuntimeException {}
