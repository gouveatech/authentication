<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

use Throwable;

/** Reports protected internal failures without returning account or credential details to public callers. */
interface AuthenticationIncidentReporterInterface
{
    /** The implementation must write only to a restricted diagnostic channel and must not expose secrets. */
    public function report(string $operation, #[\SensitiveParameter] Throwable $failure): void;
}
