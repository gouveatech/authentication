<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

/** Atomic limiter port. Keys passed by the package are keyed pseudonyms, not account identifiers. */
interface AuthenticationRateLimiterInterface
{
    /** Atomically record one attempt and return whether processing may continue. */
    public function acquire(#[\SensitiveParameter] string $bucket): bool;

    /** Clear the bucket after successful authentication. */
    public function reset(#[\SensitiveParameter] string $bucket): void;
}
