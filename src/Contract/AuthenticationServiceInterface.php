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
        #[\SensitiveParameter] SessionManagerInterface $session,
        #[\SensitiveParameter] string $context = 'default',
    ): ?AuthenticatedIdentity;

    /** Revalidate the session identity and current user state on every use. */
    public function currentIdentity(
        #[\SensitiveParameter] SessionManagerInterface $session,
        #[\SensitiveParameter] string $expectedContext,
    ): ?AuthenticatedIdentity;

    public function currentUser(
        #[\SensitiveParameter] SessionManagerInterface $session,
        #[\SensitiveParameter] string $expectedContext,
    ): ?AuthenticatableInterface;

    /** Invalidates the current session and all of its attributes. */
    public function logout(#[\SensitiveParameter] SessionManagerInterface $session): void;
}
