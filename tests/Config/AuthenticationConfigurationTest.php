<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Config;

use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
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

    public function testRateLimitKeyIsNotExposedByCommonDumpsCastsOrExport(): void
    {
        $secret = str_repeat('sensitive-hmac-material-', 2);
        $configuration = new AuthenticationConfiguration($secret);
        ob_start();
        var_dump($configuration);
        $varDump = (string) ob_get_clean();
        ob_start();
        var_dump((array) $configuration);
        $castDump = (string) ob_get_clean();

        foreach ([
            $varDump,
            $castDump,
            print_r($configuration, true),
            var_export($configuration, true),
            var_export((array) $configuration, true),
        ] as $dump) {
            self::assertStringNotContainsString($secret, $dump);
        }

        $this->expectException(LogicException::class);
        $copy = clone $configuration;
        self::assertNotSame($configuration, $copy);
    }

    public function testResolvedIdentityBucketsAreStableAcrossAliases(): void
    {
        $configuration = new AuthenticationConfiguration(str_repeat('secret-', 5));
        $canonical = new AuthenticatedIdentity('user', 'account-1', 'tenant-a', '1');

        self::assertSame(
            $configuration->identityRateLimitBucket('login', $canonical),
            $configuration->identityRateLimitBucket(
                'login',
                new AuthenticatedIdentity('user', 'account-1', 'tenant-a', '2'),
            ),
        );
        self::assertNotSame(
            $configuration->identityRateLimitBucket('login', $canonical),
            $configuration->identityRateLimitBucket(
                'login',
                new AuthenticatedIdentity('user', 'account-1', 'tenant-b', '1'),
            ),
        );
    }

    public function testInputBucketsNormalizeUnicodeWhitespaceAndAvailableCanonicalForms(): void
    {
        $configuration = new AuthenticationConfiguration(str_repeat('secret-', 5));
        $plain = $configuration->rateLimitBucket('login', 'tenant-a', 'ada@example.test');

        self::assertSame(
            $plain,
            $configuration->rateLimitBucket('login', 'tenant-a', "\u{00A0}ada@example.test\u{00A0}"),
        );

        if (class_exists(\Normalizer::class)) {
            self::assertSame(
                $plain,
                $configuration->rateLimitBucket('login', 'tenant-a', "\u{FF21}da@example.test"),
            );
            self::assertSame(
                $configuration->rateLimitBucket('login', 'tenant-a', "é@example.test"),
                $configuration->rateLimitBucket('login', 'tenant-a', "e\u{0301}@example.test"),
            );
        }

        if (function_exists('mb_convert_case') && defined('MB_CASE_FOLD')) {
            self::assertSame(
                $configuration->rateLimitBucket('login', 'tenant-a', 'élio@example.test'),
                $configuration->rateLimitBucket('login', 'tenant-a', 'ÉLIO@example.test'),
            );
        }
    }
}
