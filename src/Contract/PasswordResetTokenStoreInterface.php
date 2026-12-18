<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;

/** Persistent, atomic storage port for expiring, single-use password reset tokens. */
interface PasswordResetTokenStoreInterface
{
    /** Store only the SHA-256 digest; expireAt is a Unix timestamp in seconds. */
    public function issue(AuthenticatedIdentity $identity, string $tokenDigest, int $expiresAt): void;

    /** Atomically return and consume an unexpired digest for the expected context. */
    public function consume(string $tokenDigest, int $now, string $expectedContext): ?AuthenticatedIdentity;

    /** Revoke outstanding tokens for an identity after a password change. */
    public function revokeFor(AuthenticatedIdentity $identity): void;
}
