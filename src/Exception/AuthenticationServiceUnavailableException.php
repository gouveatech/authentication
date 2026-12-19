<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Exception;

use RuntimeException;
use Throwable;

/** Safe public message with an internal cause chain for protected diagnostics. */
final class AuthenticationServiceUnavailableException extends RuntimeException
{
    /** @var list<Throwable> */
    private array $causes;

    /** @param list<Throwable> $causes */
    public function __construct(#[\SensitiveParameter] array $causes = [])
    {
        parent::__construct('Authentication is temporarily unavailable.', 0, $causes[0] ?? null);
        $this->causes = $causes;
    }

    /** @return list<Throwable> */
    public function causes(): array
    {
        return $this->causes;
    }
}
