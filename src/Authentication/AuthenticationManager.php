<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Authentication;

use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticationIncidentReporterInterface;
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\AuthenticatableInterface;
use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Session\Contract\SessionManagerInterface;
use RuntimeException;
use Throwable;

/** Stateless authentication operations; all mutable identity is passed through the request session. */
final class AuthenticationManager implements AuthenticationServiceInterface
{
    public function __construct(
        private readonly UserProviderInterface $users,
        private readonly CredentialVerifierInterface $credentials,
        private readonly AuthenticationRateLimiterInterface $limiter,
        private readonly AuthenticationConfiguration $configuration,
        private readonly AuthenticationIncidentReporterInterface $incidents,
    ) {
    }

    public function authenticate(
        #[\SensitiveParameter] string $identifier,
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] SessionManagerInterface $session,
        #[\SensitiveParameter] string $context = 'default',
    ): ?AuthenticatedIdentity {
        self::assertContext($context);
        $bucketValue = strlen($identifier) <= 1024 ? $identifier : 'oversize:' . hash('sha256', $identifier);
        $bucket = $this->configuration->rateLimitBucket('login', $context, $bucketValue);
        if (!$this->acquireRateLimit($bucket)) {
            return null;
        }
        if (trim($identifier) === '' || strlen($identifier) > 1024
            || !$this->isValidPassword($password)
        ) {
            $this->acquireIdentityBucket(
                'login.unresolved-rate-limit',
                $this->configuration->unresolvedIdentityRateLimitBucket('login', $context),
            );
            $this->verifyUnknownPassword($password);
            return null;
        }

        $user = $this->retrieveByCredentials($identifier, $context);
        if ($user === null) {
            $this->acquireIdentityBucket(
                'login.unresolved-rate-limit',
                $this->configuration->unresolvedIdentityRateLimitBucket('login', $context),
            );
            $this->verifyUnknownPassword($password);
            return null;
        }

        $userContext = $this->userContext($user);
        if ($userContext !== $context) {
            $this->acquireIdentityBucket(
                'login.unresolved-rate-limit',
                $this->configuration->unresolvedIdentityRateLimitBucket('login', $context),
            );
            $this->verifyUnknownPassword($password);
            return null;
        }

        $identity = $this->identityFromUser($user);

        $identityBucket = $this->configuration->identityRateLimitBucket('login', $identity);
        $identityBucketAllowed = $this->acquireIdentityBucket('login.identity-rate-limit', $identityBucket);

        $passwordValid = $this->verifyPassword($password, $this->userPasswordHash($user));
        $enabled = $this->userIsEnabled($user);
        if (!$passwordValid || !$enabled || !$identityBucketAllowed) {
            return null;
        }

        if ($this->passwordNeedsRehash($this->userPasswordHash($user))) {
            $newHash = $this->hashPassword($password);
            $rehashPersisted = $this->updatePasswordHash($user, $newHash, $identity->version);
            if (!$rehashPersisted) {
                return null;
            }
        }

        try {
            $session->regenerate();
            $this->writeIdentityToSession($session, $identity);
            $this->resetRateLimitBuckets($bucket, $identityBucket);
        } catch (Throwable $failure) {
            $causes = [$failure];
            try {
                $session->invalidate();
            } catch (Throwable $cleanupFailure) {
                $causes[] = $cleanupFailure;
            }
            try {
                $session->abort();
            } catch (Throwable $abortFailure) {
                $causes[] = $abortFailure;
            }
            throw new AuthenticationServiceUnavailableException($causes);
        }

        return $identity;
    }

    public function currentIdentity(
        #[\SensitiveParameter] SessionManagerInterface $session,
        #[\SensitiveParameter] string $expectedContext,
    ): ?AuthenticatedIdentity
    {
        $resolved = $this->resolveCurrent($session, $expectedContext);
        return $resolved['identity'] ?? null;
    }

    public function currentUser(
        #[\SensitiveParameter] SessionManagerInterface $session,
        #[\SensitiveParameter] string $expectedContext,
    ): ?AuthenticatableInterface
    {
        $resolved = $this->resolveCurrent($session, $expectedContext);
        return $resolved['user'] ?? null;
    }

    public function logout(#[\SensitiveParameter] SessionManagerInterface $session): void
    {
        try {
            $session->invalidate();
        } catch (Throwable $failure) {
            $causes = [$failure];
            try {
                $session->abort();
            } catch (Throwable $abortFailure) {
                $causes[] = $abortFailure;
            }
            throw new AuthenticationServiceUnavailableException($causes);
        }
    }

    /** @return array{identity: AuthenticatedIdentity, user: AuthenticatableInterface}|null */
    private function resolveCurrent(
        #[\SensitiveParameter] SessionManagerInterface $session,
        #[\SensitiveParameter] string $expectedContext,
    ): ?array
    {
        try {
            self::assertContext($expectedContext);
            if (!$session->has($this->configuration->identitySessionKey)) {
                return null;
            }

            $identity = AuthenticatedIdentity::fromSessionValue(
                $session->get($this->configuration->identitySessionKey),
            );
            if ($identity === null) {
                $session->remove($this->configuration->identitySessionKey);
                return null;
            }

            if ($identity->context !== $expectedContext) {
                $session->invalidate();
                return null;
            }

            $user = $this->retrieveByIdentity($identity);
            if ($user === null
                || !$this->userIsEnabled($user)
                || !$this->identityMatchesUser($identity, $user)
            ) {
                $session->invalidate();
                return null;
            }

            return ['identity' => $identity, 'user' => $user];
        } catch (AuthenticationServiceUnavailableException $failure) {
            throw $failure;
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function acquireRateLimit(#[\SensitiveParameter] string $bucket): bool
    {
        try {
            return $this->limiter->acquire($bucket);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function resetRateLimitBuckets(
        #[\SensitiveParameter] string $bucket,
        #[\SensitiveParameter] string $identityBucket,
    ): void
    {
        try {
            $this->limiter->reset($bucket);
            $this->limiter->reset($identityBucket);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function writeIdentityToSession(
        #[\SensitiveParameter] SessionManagerInterface $session,
        #[\SensitiveParameter] AuthenticatedIdentity $identity,
    ): void {
        try {
            $session->set($this->configuration->identitySessionKey, $identity->toSessionValue());
        } catch (Throwable $failure) {
            // Session v0.1.0 includes set() arguments in its trace; never retain that raw exception.
            throw new RuntimeException('Session identity write failed (' . $failure::class . ').');
        }
    }

    private function isValidPassword(#[\SensitiveParameter] string $password): bool
    {
        try {
            return $this->credentials->isValidPassword($password);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function verifyUnknownPassword(#[\SensitiveParameter] string $password): bool
    {
        try {
            return $this->credentials->verifyUnknown($password);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function verifyPassword(
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] string $passwordHash,
    ): bool {
        try {
            return $this->credentials->verify($password, $passwordHash);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function passwordNeedsRehash(#[\SensitiveParameter] string $passwordHash): bool
    {
        try {
            return $this->credentials->needsRehash($passwordHash);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function hashPassword(#[\SensitiveParameter] string $password): string
    {
        try {
            return $this->credentials->hash($password);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function retrieveByCredentials(
        #[\SensitiveParameter] string $identifier,
        #[\SensitiveParameter] string $context,
    ): ?AuthenticatableInterface {
        try {
            return $this->users->retrieveByCredentials($identifier, $context);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function retrieveByIdentity(#[\SensitiveParameter] AuthenticatedIdentity $identity): ?AuthenticatableInterface
    {
        try {
            return $this->users->retrieveByIdentity($identity);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function identityFromUser(#[\SensitiveParameter] AuthenticatableInterface $user): AuthenticatedIdentity
    {
        try {
            return AuthenticatedIdentity::fromUser($user);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function userContext(#[\SensitiveParameter] AuthenticatableInterface $user): string
    {
        try {
            return $user->authenticationContext();
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function userPasswordHash(#[\SensitiveParameter] AuthenticatableInterface $user): string
    {
        try {
            return $user->authenticationPasswordHash();
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function userIsEnabled(#[\SensitiveParameter] AuthenticatableInterface $user): bool
    {
        try {
            return $user->authenticationEnabled();
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function updatePasswordHash(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool {
        try {
            return $this->users->updatePasswordHash($user, $passwordHash, $expectedVersion);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function identityMatchesUser(
        #[\SensitiveParameter] AuthenticatedIdentity $identity,
        #[\SensitiveParameter] AuthenticatableInterface $user,
    ): bool {
        try {
            return $identity->matches($user);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function acquireIdentityBucket(string $operation, #[\SensitiveParameter] string $bucket): bool
    {
        try {
            return $this->acquireRateLimit($bucket);
        } catch (Throwable $failure) {
            $this->reportIncident($operation, $failure);
            return false;
        }
    }

    private static function serviceUnavailable(#[\SensitiveParameter] Throwable $failure): AuthenticationServiceUnavailableException
    {
        return $failure instanceof AuthenticationServiceUnavailableException
            ? $failure
            : new AuthenticationServiceUnavailableException([$failure]);
    }

    private function reportIncident(string $operation, #[\SensitiveParameter] Throwable $failure): void
    {
        try {
            $this->incidents->report($operation, $failure);
        } catch (Throwable $reportingFailure) {
            $message = sprintf(
                '[GouveaTech Authentication] protected diagnostics failed for %s (%s; reporter %s).',
                preg_match('/\A[a-z0-9._-]{1,80}\z/D', $operation) === 1 ? $operation : 'unknown-operation',
                self::safeFailureClasses($failure),
                $reportingFailure::class,
            );
            try {
                error_log($message);
            } catch (Throwable) {
                // The public result remains uniform even if all configured diagnostic channels are unavailable.
            }
        }
    }

    private static function safeFailureClasses(#[\SensitiveParameter] Throwable $failure): string
    {
        $classes = [$failure::class];
        if ($failure instanceof AuthenticationServiceUnavailableException) {
            foreach ($failure->causes() as $cause) {
                $classes[] = $cause::class;
            }
        } elseif ($failure->getPrevious() !== null) {
            $classes[] = $failure->getPrevious()::class;
        }

        return implode(',', array_slice($classes, 0, 8));
    }

    private static function assertContext(#[\SensitiveParameter] string $context): void
    {
        if ($context === ''
            || strlen($context) > 255
            || preg_match('//u', $context) !== 1
            || preg_match('/[\x00-\x1f\x7f]/', $context) === 1
        ) {
            throw new \InvalidArgumentException('The authentication context is invalid.');
        }
    }
}
