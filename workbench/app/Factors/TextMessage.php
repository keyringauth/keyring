<?php

declare(strict_types=1);

namespace Workbench\App\Factors;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Notification;
use Keyring\Enums\Category;
use Keyring\Factors\CodeFactor;
use Keyring\Models\Authenticator;
use Keyring\Notifications\VerificationCode;

/**
 * The contract app's own code factor, `text`: a step at sign in sent to an
 * address of its own, as a text message to a number given at enrollment
 * would be. Its "number" is an email address, and a code goes out as the
 * verification code email to it, so the suite reads it with the mail hook.
 * Only a user who adds one ever sees it.
 */
class TextMessage extends CodeFactor
{
    public function key(): string
    {
        return 'text';
    }

    public function categories(Authenticator $authenticator): array
    {
        return [Category::Address];
    }

    protected function defaultName(Authenticatable&Model $user): string
    {
        return 'Text message';
    }

    protected function newAuthenticator(Authenticatable&Model $user, Request $request): Authenticator
    {
        $number = $request->validate(['phone' => ['required', 'string', 'max:255']])['phone'];

        return parent::newAuthenticator($user, $request)->forceFill(['secret' => $number]);
    }

    protected function deliver(Authenticatable&Model $user, Authenticator $authenticator, #[\SensitiveParameter] string $code): void
    {
        Notification::route('mail', (string) $authenticator->secret)
            ->notifyNow(new VerificationCode($code, intdiv($this->ttl, 60), ! $authenticator->exists));
    }
}
