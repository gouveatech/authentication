<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;

/** Persistent, atomic storage port for expiring, single-use password reset tokens. */
interface PasswordResetTokenStoreInterface
{
    /**
     * Store only the SHA-256 digest and atomically revoke/replace every pending token for this account identity
     * across credential versions. Concurrent issues must leave at most one pending token for the account.
     */
    public function issue(
        #[\SensitiveParameter] AuthenticatedIdentity $identity,
        #[\SensitiveParameter] string $tokenDigest,
        int $expiresAt,
    ): void;

    /** Read a valid token identity without consuming it, for per-identity rate limiting. */
    public function findValid(
        #[\SensitiveParameter] string $tokenDigest,
        int $now,
        #[\SensitiveParameter] string $expectedContext,
    ): ?AuthenticatedIdentity;

    /** Atomically return and consume an unexpired digest for the expected context. */
    public function consume(
        #[\SensitiveParameter] string $tokenDigest,
        int $now,
        #[\SensitiveParameter] string $expectedContext,
    ): ?AuthenticatedIdentity;

    /** Atomically revoke only this pending token digest, for example after its delivery failed. */
    public function revokeToken(#[\SensitiveParameter] string $tokenDigest): void;

    /** Revoke outstanding tokens bound to this exact credential version. */
    public function revokeFor(#[\SensitiveParameter] AuthenticatedIdentity $identity): void;
}
