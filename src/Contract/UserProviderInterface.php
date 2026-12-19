<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;

/** Application-owned lookup and credential persistence. No schema is imposed. */
interface UserProviderInterface
{
    /** Resolve a login identifier only inside the supplied application/tenant context. */
    public function retrieveByCredentials(
        #[\SensitiveParameter] string $identifier,
        #[\SensitiveParameter] string $context,
    ): ?AuthenticatableInterface;

    /** Re-load and validate an identity within the currently active application/tenant context. */
    public function retrieveByIdentity(#[\SensitiveParameter] AuthenticatedIdentity $identity): ?AuthenticatableInterface;

    /** Persist a stronger hash after a successful password verification without revoking sessions. */
    public function updatePasswordHash(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool;

    /** Compare-and-swap the credential version, then replace the password and advance it atomically. */
    public function replacePassword(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool;
}
