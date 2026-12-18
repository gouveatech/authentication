<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Recovery;

use GouveaTech\Authentication\Contract\AuthenticatableInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Recovery\PasswordRecoveryManager;
use GouveaTech\Authentication\Tests\Support\TestFixture;
use GouveaTech\Authentication\Tests\Support\TestUser;
use Throwable;

/** Provider double returns independent snapshots and performs version-CAS writes. */
final class FiberSnapshotUserProvider implements UserProviderInterface
{
    public function __construct(
        public readonly TestUser $storedUser,
        private readonly bool $suspendIdentityReads = false,
    )
    {
    }

    public function retrieveByCredentials(#[\SensitiveParameter] string $identifier, string $context): ?AuthenticatableInterface
    {
        return in_array($identifier, [$this->storedUser->id, 'ada@example.test'], true)
            && $context === $this->storedUser->context
            ? $this->storedUser
            : null;
    }

    public function retrieveByIdentity(AuthenticatedIdentity $identity): AuthenticatableInterface
    {
        $snapshot = new TestUser(
            $this->storedUser->id,
            $this->storedUser->passwordHash,
            $this->storedUser->context,
            $this->storedUser->version,
            $this->storedUser->enabled,
            $this->storedUser->subject,
        );
        if ($this->suspendIdentityReads && \Fiber::getCurrent() !== null) {
            \Fiber::suspend('identity-snapshot');
        }

        return $snapshot;
    }

    public function updatePasswordHash(
        AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool {
        if ($this->storedUser->version !== $expectedVersion) {
            return false;
        }
        $this->storedUser->passwordHash = $passwordHash;
        return true;
    }

    public function replacePassword(
        AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool {
        if ($this->storedUser->version !== $expectedVersion) {
            return false;
        }
        $this->storedUser->passwordHash = $passwordHash;
        $this->storedUser->version = (string) ((int) $this->storedUser->version + 1);
        return true;
    }
}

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
        self::assertCount(2, $this->limiter->acquired);
    }

    public function testUnknownAccountHasGenericVoidOutcomeAndNoDelivery(): void
    {
        $this->recovery->request('unknown@example.test');

        self::assertSame([], $this->delivery->deliveries);
        self::assertSame([], $this->resetStore->records);
        self::assertCount(2, $this->limiter->acquired);
        self::assertNotSame('unknown@example.test', $this->limiter->acquired[0]);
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

    public function testInvalidPasswordDoesNotConsumeValidRecoveryToken(): void
    {
        $this->recovery->request('ada@example.test');
        $token = $this->delivery->deliveries[0]['token'];
        $digest = hash('sha256', $token);

        self::assertFalse($this->recovery->complete($token, "new\0password"));
        self::assertFalse($this->recovery->complete($token, str_repeat('A', 72) . 'extra'));
        self::assertArrayHasKey($digest, $this->resetStore->records);
        self::assertSame('1', $this->user->version);

        self::assertTrue($this->recovery->complete($token, 'valid-new-password'));
    }

    public function testIssuingAnotherTokenAtomicallyReplacesThePendingToken(): void
    {
        $this->recovery->request('ada@example.test');
        $firstToken = $this->delivery->deliveries[0]['token'];
        $this->recovery->request('ada@example.test');
        $secondToken = $this->delivery->deliveries[1]['token'];

        self::assertCount(1, $this->resetStore->records);
        self::assertArrayNotHasKey(hash('sha256', $firstToken), $this->resetStore->records);
        self::assertArrayHasKey(hash('sha256', $secondToken), $this->resetStore->records);
    }

    public function testCompareAndSwapRejectsTheOlderConcurrentTokenSnapshot(): void
    {
        $provider = new FiberSnapshotUserProvider($this->user);
        $recovery = new PasswordRecoveryManager(
            $provider,
            $this->credentials,
            $this->limiter,
            $this->resetStore,
            $this->delivery,
            new \GouveaTech\Security\Token\TokenGenerator(),
            $this->clock,
            $this->configuration,
            $this->incidents,
        );
        $recovery->request('ada@example.test');
        $olderToken = $this->delivery->deliveries[0]['token'];
        $recovery->request('ada@example.test');
        $newerToken = $this->delivery->deliveries[1]['token'];

        // Model two requests that both read pre-revocation snapshots during an issuance race.
        $this->resetStore->records[hash('sha256', $olderToken)] = [
            'identity' => AuthenticatedIdentity::fromUser($this->user),
            'expiresAt' => $this->clock->time + 3600,
        ];
        $this->resetStore->suspendAfterConsume = true;
        $newer = new \Fiber(fn (): bool => $recovery->complete($newerToken, 'password-from-newer-token'));
        $older = new \Fiber(fn (): bool => $recovery->complete($olderToken, 'password-from-older-token'));

        self::assertSame('token-consumed', $newer->start());
        self::assertSame('token-consumed', $older->start());
        $newer->resume();
        $older->resume();

        self::assertTrue($newer->getReturn());
        self::assertFalse($older->getReturn());
        self::assertSame('2', $this->user->version);
        self::assertTrue($this->credentials->verify('password-from-newer-token', $this->user->passwordHash));
        self::assertFalse($this->credentials->verify('password-from-older-token', $this->user->passwordHash));
    }

    public function testOlderCompletionDoesNotRevokeTokenIssuedForNewCredentialVersion(): void
    {
        $this->recovery->request('ada@example.test');
        $olderToken = $this->delivery->deliveries[0]['token'];
        $this->resetStore->suspendAfterConsume = true;
        $olderCompletion = new \Fiber(fn (): bool => $this->recovery->complete($olderToken, 'stale-reset-password'));

        self::assertSame('token-consumed', $olderCompletion->start());

        // Simulate another successful credential update and a recovery request on its new version.
        $this->user->passwordHash = $this->hasher->hash('concurrent-password');
        $this->user->version = '2';
        $this->recovery->request('ada@example.test');
        $currentToken = $this->delivery->deliveries[1]['token'];
        $currentDigest = hash('sha256', $currentToken);

        $olderCompletion->resume();

        self::assertFalse($olderCompletion->getReturn());
        self::assertArrayHasKey($currentDigest, $this->resetStore->records);
        self::assertSame('2', $this->user->version);
        self::assertTrue($this->credentials->verify('concurrent-password', $this->user->passwordHash));
    }

    public function testExpiredAndWrongContextTokensAreRejectedWithoutConsumption(): void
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

    public function testDeliveryFailureHasTheSamePublicOutcomeAsUnknownAccount(): void
    {
        $this->delivery->fail = true;
        $invoke = function (string $identifier): string {
            try {
                $this->recovery->request($identifier);
                return 'returned';
            } catch (Throwable) {
                return 'threw';
            }
        };

        self::assertSame($invoke('ada@example.test'), $invoke('unknown@example.test'));
        self::assertSame([], $this->resetStore->records);
        self::assertCount(1, $this->incidents->reported);
        self::assertSame('password-recovery.delivery', $this->incidents->reported[0]['operation']);
    }

    public function testRecoveryTokenIsRedactedFromDeliveryFailureTraceOnPhp82AndLater(): void
    {
        if (PHP_VERSION_ID < 80200) {
            self::markTestSkipped('SensitiveParameter redacts stack arguments starting with PHP 8.2.');
        }

        $this->delivery->fail = true;
        $this->recovery->request('ada@example.test');
        $token = $this->delivery->lastAttemptedToken;
        $reportedFailure = $this->incidents->reported[0]['failure'];
        self::assertInstanceOf(AuthenticationServiceUnavailableException::class, $reportedFailure);
        $causes = $reportedFailure->causes();
        self::assertNotEmpty($causes);
        $failure = $causes[0];

        self::assertNotSame('', $token);
        self::assertStringNotContainsString($token, $failure->getTraceAsString());
        self::assertSame([], $this->resetStore->records);
    }

    public function testTokenStoreFailureIsReportedWithoutExposingAccountExistence(): void
    {
        $this->resetStore->fail = true;
        $this->recovery->request('ada@example.test');

        self::assertSame([], $this->delivery->deliveries);
        self::assertCount(1, $this->incidents->reported);
        self::assertSame('password-recovery.request', $this->incidents->reported[0]['operation']);
    }

    public function testDiagnosticFailureFallsBackToSafeErrorLogAndKeepsPublicOutcomeUniform(): void
    {
        $logFile = tempnam(sys_get_temp_dir(), 'gtauth-diagnostics-');
        self::assertIsString($logFile);
        $previousErrorLog = ini_get('error_log');
        ini_set('error_log', $logFile);
        $this->delivery->fail = true;
        $this->incidents->fail = true;

        try {
            $this->recovery->request('ada@example.test');
            $log = file_get_contents($logFile);
        } finally {
            if (is_string($previousErrorLog)) {
                ini_set('error_log', $previousErrorLog);
            }
            unlink($logFile);
        }

        self::assertIsString($log);
        self::assertStringContainsString('protected diagnostics failed', $log);
        self::assertStringContainsString('AuthenticationServiceUnavailableException', $log);
        self::assertStringNotContainsString('private delivery detail', $log);
    }

    public function testInvalidClockFailsClosedAndIsReportedWithoutIssuingToken(): void
    {
        $this->clock->time = -1;
        $this->recovery->request('ada@example.test');

        self::assertSame([], $this->resetStore->records);
        self::assertSame([], $this->delivery->deliveries);
        self::assertCount(1, $this->incidents->reported);
    }

    public function testIdentityRateLimitBucketUnifiesAliasesInRecoveryRequests(): void
    {
        $variants = ['ada@example.test', 'ADA@example.test', "ada@example.test\u{00A0}"];
        foreach ($variants as $variant) {
            $this->users->users[$variant] = $this->user;
            $this->recovery->request($variant);
        }

        $identityBuckets = [];
        foreach (array_chunk($this->limiter->acquired, 2) as $pair) {
            $identityBuckets[] = $pair[1];
        }
        self::assertCount(3, $identityBuckets);
        self::assertCount(1, array_unique($identityBuckets));
    }
}
