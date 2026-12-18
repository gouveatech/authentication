<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

/** Minimal user contract; implementations must not expose persistence records wholesale. */
interface AuthenticatableInterface
{
    /** A stable, lowercase namespace such as "user" or "platform-admin". */
    public function authenticationSubject(): string;

    /** A stable, opaque identifier within the subject and context. */
    public function authenticationIdentifier(): string;

    /** The application or tenant context that owns this identity. */
    public function authenticationContext(): string;

    /** Return the stored password hash, never a plaintext password. */
    public function authenticationPasswordHash(): string;

    /** A monotonically changed or otherwise unique credential/session version. */
    public function authenticationVersion(): string;

    public function authenticationEnabled(): bool;
}
