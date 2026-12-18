<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Identity;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use PHPUnit\Framework\TestCase;

final class AuthenticatedIdentityTest extends TestCase
{
    public function testIdentityRoundTripsOnlyScalarSessionValues(): void
    {
        $identity = new AuthenticatedIdentity('clinic-user', 'user-12', 'clinic-9', 'version-4');

        self::assertSame([
            'subject' => 'clinic-user',
            'identifier' => 'user-12',
            'context' => 'clinic-9',
            'version' => 'version-4',
        ], $identity->toSessionValue());
        self::assertEquals($identity, AuthenticatedIdentity::fromSessionValue($identity->toSessionValue()));
    }

    public function testMalformedSessionIdentityIsRejected(): void
    {
        self::assertNull(AuthenticatedIdentity::fromSessionValue(['identifier' => 'user-12']));
        self::assertNull(AuthenticatedIdentity::fromSessionValue([
            'subject' => 'User',
            'identifier' => 'user-12',
            'context' => 'clinic-9',
            'version' => '1',
        ]));
        self::assertNull(AuthenticatedIdentity::fromSessionValue([
            'subject' => 'user',
            'identifier' => "bad\0id",
            'context' => 'clinic-9',
            'version' => '1',
        ]));
    }
}
