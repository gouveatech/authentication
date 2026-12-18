<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Session\Contract\SessionManagerInterface;

interface AuthenticationServiceInterface
{
    /** Returns null for rejected or throttled credentials; operational failures throw a safe exception. */
    public function authenticate(
        #[\SensitiveParameter] string $identifier,
        #[\SensitiveParameter] string $password,
        SessionManagerInterface $session,
        string $context = 'default',
    ): ?AuthenticatedIdentity;

    /** Revalidate the session identity and current user state on every use. */
    public function currentIdentity(SessionManagerInterface $session, string $expectedContext): ?AuthenticatedIdentity;

    public function currentUser(SessionManagerInterface $session, string $expectedContext): ?AuthenticatableInterface;

    /** Invalidates the current session and all of its attributes. */
    public function logout(SessionManagerInterface $session): void;
}
