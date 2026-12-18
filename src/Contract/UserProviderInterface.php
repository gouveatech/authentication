<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;

/** Application-owned lookup and credential persistence. No schema is imposed. */
interface UserProviderInterface
{
    /** Resolve a login identifier only inside the supplied application/tenant context. */
    public function retrieveByCredentials(string $identifier, string $context): ?AuthenticatableInterface;

    /** Re-load and validate an identity within the currently active application/tenant context. */
    public function retrieveByIdentity(AuthenticatedIdentity $identity): ?AuthenticatableInterface;

    /** Persist a stronger hash after a successful password verification without revoking sessions. */
    public function updatePasswordHash(AuthenticatableInterface $user, string $passwordHash): void;

    /** Atomically replace a password and advance its authentication version to revoke existing sessions. */
    public function replacePassword(AuthenticatableInterface $user, string $passwordHash): void;
}
