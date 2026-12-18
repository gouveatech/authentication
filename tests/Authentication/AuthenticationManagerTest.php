<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Authentication;

use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Authentication\AuthenticationManager;
use GouveaTech\Authentication\Tests\Support\AlwaysRehashVerifier;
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
        self::assertSame($this->user, $this->authentication->currentUser($this->session));
        self::assertSame($this->limiter->acquired[0] ?? null, $this->limiter->reset[0] ?? null);
        self::assertNotSame('ada@example.test', $this->limiter->acquired[0] ?? null);
    }

    public function testWrongAndUnknownCredentialsAreIndistinguishableAndDoNotMutateSession(): void
    {
        self::assertNull($this->authentication->authenticate('ada@example.test', 'wrong-password', $this->session));
        self::assertNull($this->authentication->authenticate('missing@example.test', 'wrong-password', $this->session));

        self::assertSame([], $this->session->values);
        self::assertSame(0, $this->session->regenerations);
        self::assertCount(2, $this->limiter->acquired);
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

        self::assertNull($this->authentication->currentIdentity($this->session));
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

        self::assertSame($this->user, $this->authentication->currentUser($firstRequestSession));
        self::assertNull($this->authentication->currentUser($secondRequestSession));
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
        self::assertCount(2, $this->limiter->acquired);
        self::assertSame([], $this->session->values);
    }
}
