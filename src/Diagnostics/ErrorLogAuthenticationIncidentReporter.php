<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Diagnostics;

use GouveaTech\Authentication\Contract\AuthenticationIncidentReporterInterface;
use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use RuntimeException;
use Throwable;

/** Emits only operation and exception class names to PHP's configured error log. */
final class ErrorLogAuthenticationIncidentReporter implements AuthenticationIncidentReporterInterface
{
    public function report(string $operation, #[\SensitiveParameter] Throwable $failure): void
    {
        $classes = [$failure::class];
        $causes = $failure instanceof AuthenticationServiceUnavailableException
            ? $failure->causes()
            : [$failure->getPrevious()];
        foreach ($causes as $cause) {
            for ($depth = 0; $cause !== null && $depth < 8; $depth++, $cause = $cause->getPrevious()) {
                $classes[] = $cause::class;
            }
        }

        $message = sprintf(
            '[GouveaTech Authentication] %s failed (%s).',
            self::safeOperation($operation),
            implode(' <- ', $classes),
        );

        if (!error_log($message)) {
            throw new RuntimeException('The authentication incident could not be written to the error log.');
        }
    }

    private static function safeOperation(string $operation): string
    {
        return preg_match('/\A[a-z0-9._-]{1,80}\z/D', $operation) === 1 ? $operation : 'unknown-operation';
    }
}
