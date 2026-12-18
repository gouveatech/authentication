<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

interface CredentialVerifierInterface
{
    public function isValidPassword(#[\SensitiveParameter] string $password): bool;

    public function hash(#[\SensitiveParameter] string $password): string;

    public function verify(
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] string $passwordHash,
    ): bool;

    public function needsRehash(#[\SensitiveParameter] string $passwordHash): bool;

    /** Perform a password verification for an unknown account to reduce timing differences. */
    public function verifyUnknown(#[\SensitiveParameter] string $password): bool;
}
