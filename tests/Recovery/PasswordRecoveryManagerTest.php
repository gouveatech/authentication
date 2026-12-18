<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Recovery;

use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Tests\Support\TestFixture;

final class PasswordRecoveryManagerTest extends TestFixture
{
    public function testRequestStoresOnlyTokenDigestAndDeliversRawTokenOnce(): void
    {
        $this->recovery->request('ada@example.test');

        self::assertCount(1, $this->delivery->deliveries);
        $token = $this->delivery->deliveries[0]['token'];
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/D', $token);
        self::assertArrayHasKey(hash('sha256', $token), $this->resetStore->records);
        self::assertArrayNotHasKey($token, $this->resetStore->records);
        self::assertSame($this->clock->time + 3600, $this->delivery->deliveries[0]['expiresAt']);
    }

    public function testUnknownAccountHasGenericVoidOutcomeAndNoDelivery(): void
    {
        $this->recovery->request('unknown@example.test');

        self::assertSame([], $this->delivery->deliveries);
        self::assertSame([], $this->resetStore->records);
        self::assertNotSame('unknown@example.test', $this->limiter->acquired[0] ?? null);
    }

    public function testCompletionConsumesTokenOnceAndAdvancesCredentialVersion(): void
    {
        $this->recovery->request('ada@example.test');
        $token = $this->delivery->deliveries[0]['token'];

        self::assertTrue($this->recovery->complete($token, 'a-new-secure-password'));
        self::assertSame('2', $this->user->version);
        self::assertTrue($this->credentials->verify('a-new-secure-password', $this->user->passwordHash));
        self::assertFalse($this->recovery->complete($token, 'another-new-password'));
    }

    public function testExpiredAndWrongContextTokensAreRejected(): void
    {
        $this->user->context = 'clinic-1';
        $this->users->users = [];
        $this->users->add($this->user, 'ada@example.test');
        $this->recovery->request('ada@example.test', 'clinic-1');
        $token = $this->delivery->deliveries[0]['token'];

        self::assertFalse($this->recovery->complete($token, 'a-new-secure-password', 'clinic-2'));
        self::assertArrayHasKey(hash('sha256', $token), $this->resetStore->records);

        $this->clock->time += 3601;
        self::assertFalse($this->recovery->complete($token, 'a-new-secure-password', 'clinic-1'));
        self::assertSame('1', $this->user->version);
    }

    public function testDeliveryFailureRevokesIssuedTokenAndUsesSafeMessage(): void
    {
        $this->delivery->fail = true;

        try {
            $this->recovery->request('ada@example.test');
            self::fail('Expected a safe availability exception.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertSame('Authentication is temporarily unavailable.', $failure->getMessage());
        }

        self::assertSame([], $this->resetStore->records);
    }

    public function testRecoveryStoreFailureDoesNotExposeTokenOrInfrastructureMessage(): void
    {
        $this->resetStore->fail = true;

        try {
            $this->recovery->request('ada@example.test');
            self::fail('Expected a safe availability exception.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertSame('Authentication is temporarily unavailable.', $failure->getMessage());
            self::assertStringNotContainsString('private token storage detail', $failure->getMessage());
        }

        self::assertSame([], $this->delivery->deliveries);
    }

    public function testInvalidClockFailsClosedWithoutIssuingARecoveryToken(): void
    {
        $this->clock->time = -1;

        try {
            $this->recovery->request('ada@example.test');
            self::fail('Expected a safe availability exception.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertSame('Authentication is temporarily unavailable.', $failure->getMessage());
        }

        self::assertSame([], $this->resetStore->records);
        self::assertSame([], $this->delivery->deliveries);
    }
}
