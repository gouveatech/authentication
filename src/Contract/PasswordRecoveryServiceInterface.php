<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

interface PasswordRecoveryServiceInterface
{
    /** Public callers must return the same response whether or not the account exists. */
    public function request(
        #[\SensitiveParameter] string $identifier,
        #[\SensitiveParameter] string $context = 'default',
    ): void;

    /** Returns false for an invalid, expired, consumed, or wrong-context token. */
    public function complete(
        #[\SensitiveParameter] string $token,
        #[\SensitiveParameter] string $newPassword,
        #[\SensitiveParameter] string $context = 'default',
    ): bool;
}
