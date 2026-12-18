<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

interface CredentialVerifierInterface
{
    public function hash(string $password): string;

    public function verify(string $password, string $passwordHash): bool;

    public function needsRehash(string $passwordHash): bool;

    /** Perform a password verification for an unknown account to reduce timing differences. */
    public function verifyUnknown(string $password): bool;
}
