<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Security;

use GouveaTech\Authentication\Diagnostics\ErrorLogAuthenticationIncidentReporter;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class ErrorLogAuthenticationIncidentReporterTest extends TestCase
{
    public function testDefaultReporterLogsOnlyOperationAndExceptionClasses(): void
    {
        $logFile = tempnam(sys_get_temp_dir(), 'gtauth-reporter-');
        self::assertIsString($logFile);
        $previousErrorLog = ini_get('error_log');
        ini_set('error_log', $logFile);

        try {
            $cause = new RuntimeException('secret nested diagnostic');
            $failure = new RuntimeException('secret outer diagnostic', 0, $cause);
            (new ErrorLogAuthenticationIncidentReporter())->report('password-recovery.request', $failure);
            $log = file_get_contents($logFile);
        } finally {
            if (is_string($previousErrorLog)) {
                ini_set('error_log', $previousErrorLog);
            }
            unlink($logFile);
        }

        self::assertIsString($log);
        self::assertStringContainsString('password-recovery.request', $log);
        self::assertStringContainsString(RuntimeException::class, $log);
        self::assertStringNotContainsString('secret', $log);
    }
}
