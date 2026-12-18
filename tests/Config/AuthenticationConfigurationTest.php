<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Config;

use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use LogicException;
use PHPUnit\Framework\TestCase;

final class AuthenticationConfigurationTest extends TestCase
{
    public function testRateLimitBucketsAreKeyedAndPurposeScoped(): void
    {
        $configuration = new AuthenticationConfiguration(str_repeat('secret-', 5));

        $login = $configuration->rateLimitBucket('login', 'tenant-a', 'Ada@example.test');
        self::assertSame($login, $configuration->rateLimitBucket('login', 'tenant-a', 'ada@example.test'));
        self::assertNotSame($login, $configuration->rateLimitBucket('recovery-request', 'tenant-a', 'ada@example.test'));
        self::assertNotSame($login, $configuration->rateLimitBucket('login', 'tenant-b', 'ada@example.test'));
        self::assertStringNotContainsString('ada@example.test', $login);
        self::assertStringNotContainsString('secret-', print_r($configuration, true));
    }

    public function testConfigurationCannotBeSerialized(): void
    {
        $configuration = new AuthenticationConfiguration(str_repeat('secret-', 5));

        $this->expectException(LogicException::class);
        serialize($configuration);
    }
}
