<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Authentication;

use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Authentication\AuthenticationManager;
use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Authentication\Tests\Support\AlwaysRehashVerifier;
use GouveaTech\Authentication\Tests\Support\TestSession;
use GouveaTech\Authentication\Tests\Support\TestFixture;

final class AuthenticationManagerTest extends TestFixture
{
    public function testSuccessfulAuthenticationRotatesSessionAndPersistsMinimalIdentity(): void
    {
        $identity = $this->authentication->authenticate(
            'ada@example.test',
            'correct horse battery staple',
            $this->session,
        );

        self::assertInstanceOf(AuthenticatedIdentity::class, $identity);
        self::assertSame(1, $this->session->regenerations);
        self::assertSame($identity->toSessionValue(), $this->session->values[$this->configuration->identitySessionKey]);
        self::assertSame($this->user, $this->authentication->currentUser($this->session, 'default'));
        self::assertCount(2, $this->limiter->acquired);
        self::assertCount(2, $this->limiter->reset);
        self::assertSame($this->limiter->acquired[0], $this->limiter->reset[0]);
        self::assertSame($this->limiter->acquired[1], $this->limiter->reset[1]);
        self::assertNotSame('ada@example.test', $this->limiter->acquired[0] ?? null);
    }

    public function testWrongAndUnknownCredentialsAreIndistinguishableAndDoNotMutateSession(): void
    {
        self::assertNull($this->authentication->authenticate('ada@example.test', 'wrong-password', $this->session));
        self::assertNull($this->authentication->authenticate('missing@example.test', 'wrong-password', $this->session));

        self::assertSame([], $this->session->values);
        self::assertSame(0, $this->session->regenerations);
        self::assertCount(4, $this->limiter->acquired);
        self::assertNotSame('ada@example.test', $this->limiter->acquired[0]);
        self::assertNotSame('missing@example.test', $this->limiter->acquired[1]);
    }

    public function testDisabledAccountDoesNotAuthenticateEvenWithCorrectPassword(): void
    {
        $this->user->enabled = false;

        self::assertNull($this->authentication->authenticate(
            'ada@example.test',
            'correct horse battery staple',
            $this->session,
        ));
        self::assertSame([], $this->session->values);
    }

    public function testSuccessfulLoginRevalidationRevokesChangedCredentialVersion(): void
    {
        $this->authentication->authenticate('ada@example.test', 'correct horse battery staple', $this->session);
        $this->user->version = '2';

        self::assertNull($this->authentication->currentIdentity($this->session, 'default'));
        self::assertTrue($this->session->invalidated);
        self::assertSame([], $this->session->values);
    }

    public function testFailedSessionMutationInvalidatesAndFailsClosed(): void
    {
        $this->session->failSet = true;

        try {
            $this->authentication->authenticate('ada@example.test', 'correct horse battery staple', $this->session);
            self::fail('Expected a safe availability exception.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertSame('Authentication is temporarily unavailable.', $failure->getMessage());
            self::assertNotEmpty($failure->causes());
        }

        self::assertTrue($this->session->invalidated);
        self::assertSame([], $this->session->values);
    }

    public function testLimiterFailureFailsClosedWithoutLookingUpAnAccount(): void
    {
        $this->limiter->fail = true;

        try {
            $this->authentication->authenticate('ada@example.test', 'correct horse battery staple', $this->session);
            self::fail('Expected a safe availability exception.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertSame('Authentication is temporarily unavailable.', $failure->getMessage());
        }

        self::assertFalse($this->session->started);
    }

    public function testLogoutInvalidatesTheWholeSession(): void
    {
        $this->authentication->authenticate('ada@example.test', 'correct horse battery staple', $this->session);
        $this->authentication->logout($this->session);

        self::assertTrue($this->session->invalidated);
        self::assertSame([], $this->session->values);
    }

    public function testSessionStateDoesNotLeakBetweenRequestManagers(): void
    {
        $firstRequestSession = new \GouveaTech\Authentication\Tests\Support\TestSession();
        $secondRequestSession = new \GouveaTech\Authentication\Tests\Support\TestSession();
        $this->authentication->authenticate('ada@example.test', 'correct horse battery staple', $firstRequestSession);

        self::assertSame($this->user, $this->authentication->currentUser($firstRequestSession, 'default'));
        self::assertNull($this->authentication->currentUser($secondRequestSession, 'default'));
        self::assertSame([], $secondRequestSession->values);
    }

    public function testLimiterResetFailureDoesNotLeaveAnAuthenticatedSession(): void
    {
        $this->limiter->failReset = true;

        try {
            $this->authentication->authenticate('ada@example.test', 'correct horse battery staple', $this->session);
            self::fail('Expected a safe availability exception.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertSame('Authentication is temporarily unavailable.', $failure->getMessage());
        }

        self::assertTrue($this->session->invalidated);
        self::assertSame([], $this->session->values);
    }

    public function testSuccessfulVerificationUpdatesAnOutdatedPasswordHash(): void
    {
        $originalHash = $this->user->passwordHash;
        $authentication = new AuthenticationManager(
            $this->users,
            new AlwaysRehashVerifier($this->hasher),
            $this->limiter,
            $this->configuration,
            $this->incidents,
        );

        self::assertNotNull($authentication->authenticate('ada@example.test', 'correct horse battery staple', $this->session));
        self::assertSame(1, $this->users->rehashUpdates);
        self::assertNotSame($originalHash, $this->user->passwordHash);
        self::assertTrue($this->hasher->verify('correct horse battery staple', $this->user->passwordHash));
    }

    public function testOversizedOrEmptyCredentialsDoNotReachTheUserProvider(): void
    {
        self::assertNull($this->authentication->authenticate(str_repeat('a', 1025), 'valid-password', $this->session));
        self::assertNull($this->authentication->authenticate('ada@example.test', '', $this->session));

        self::assertSame(0, $this->users->credentialLookups);
        self::assertCount(4, $this->limiter->acquired);
        self::assertSame([], $this->session->values);
    }

    public function testTenantContextMismatchInvalidatesBeforeProviderLookup(): void
    {
        $tenantUser = new \GouveaTech\Authentication\Tests\Support\TestUser(
            'tenant-user',
            $this->hasher->hash('tenant-password'),
            'tenantA',
        );
        $this->session->values[$this->configuration->identitySessionKey] = AuthenticatedIdentity::fromUser($tenantUser)->toSessionValue();
        $this->users->fail = true;

        self::assertNull($this->authentication->currentIdentity($this->session, 'tenantB'));
        self::assertTrue($this->session->invalidated);
        self::assertSame(0, $this->users->identityLookups);
    }

    public function testResolvedIdentityBucketUnifiesAliasesAndUnicodeVariants(): void
    {
        $variants = ['ADA@example.test', 'ada@example.test', "e\u{0301}lio@example.test", "ÉLIO@example.test", "ada@example.test\u{00A0}"];
        foreach ($variants as $variant) {
            $this->users->users[$variant] = $this->user;
        }

        foreach ($variants as $variant) {
            self::assertNotNull($this->authentication->authenticate($variant, 'correct horse battery staple', new TestSession()));
        }

        $identityBuckets = [];
        foreach (array_chunk($this->limiter->acquired, 2) as $pair) {
            $identityBuckets[] = $pair[1];
        }
        self::assertCount(5, $identityBuckets);
        self::assertCount(1, array_unique($identityBuckets));
    }

    public function testCredentialRehashCannotOverwriteAConcurrentPasswordReset(): void
    {
        $this->recovery->request('ada@example.test');
        $resetToken = $this->delivery->deliveries[0]['token'];
        $hasher = $this->hasher;
        $verifier = new class($hasher) implements CredentialVerifierInterface {
            public function __construct(private readonly \GouveaTech\Security\Password\PasswordHasher $hasher)
            {
            }

            public function isValidPassword(#[\SensitiveParameter] string $password): bool
            {
                return $password !== '' && strlen($password) <= 72 && !str_contains($password, "\0");
            }

            public function hash(#[\SensitiveParameter] string $password): string
            {
                return $this->hasher->hash($password);
            }

            public function verify(#[\SensitiveParameter] string $password, #[\SensitiveParameter] string $passwordHash): bool
            {
                return $this->hasher->verify($password, $passwordHash);
            }

            public function needsRehash(#[\SensitiveParameter] string $passwordHash): bool
            {
                \Fiber::suspend('verified-before-rehash');
                return true;
            }

            public function verifyUnknown(#[\SensitiveParameter] string $password): bool
            {
                return false;
            }
        };
        $authentication = new AuthenticationManager(
            $this->users,
            $verifier,
            $this->limiter,
            $this->configuration,
            $this->incidents,
        );
        $session = new TestSession();
        $login = new \Fiber(fn () => $authentication->authenticate(
            'ada@example.test',
            'correct horse battery staple',
            $session,
        ));

        self::assertSame('verified-before-rehash', $login->start());
        self::assertTrue($this->recovery->complete($resetToken, 'replacement-password'));
        $login->resume();

        self::assertNull($login->getReturn());
        self::assertSame('2', $this->user->version);
        self::assertTrue($this->credentials->verify('replacement-password', $this->user->passwordHash));
        self::assertSame([], $session->values);
    }
}
