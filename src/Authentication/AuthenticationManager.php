<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Authentication;

use Closure;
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
        SessionManagerInterface $session,
        string $context = 'default',
    ): ?AuthenticatedIdentity {
        self::assertContext($context);
        $bucketValue = strlen($identifier) <= 1024 ? $identifier : 'oversize:' . hash('sha256', $identifier);
        $bucket = $this->configuration->rateLimitBucket('login', $context, $bucketValue);
        if (!$this->callBoolean(fn (): bool => $this->limiter->acquire($bucket))) {
            return null;
        }
        if (trim($identifier) === '' || strlen($identifier) > 1024
            || !$this->callBoolean(fn (): bool => $this->credentials->isValidPassword($password))
        ) {
            $this->acquireIdentityBucket(
                'login.unresolved-rate-limit',
                $this->configuration->unresolvedIdentityRateLimitBucket('login', $context),
            );
            $this->callBoolean(fn (): bool => $this->credentials->verifyUnknown($password));
            return null;
        }

        $user = $this->callUser(fn (): ?AuthenticatableInterface => $this->users->retrieveByCredentials($identifier, $context));
        if ($user === null) {
            $this->acquireIdentityBucket(
                'login.unresolved-rate-limit',
                $this->configuration->unresolvedIdentityRateLimitBucket('login', $context),
            );
            $this->callBoolean(fn (): bool => $this->credentials->verifyUnknown($password));
            return null;
        }

        $userContext = $this->callString(fn (): string => $user->authenticationContext());
        if ($userContext !== $context) {
            $this->acquireIdentityBucket(
                'login.unresolved-rate-limit',
                $this->configuration->unresolvedIdentityRateLimitBucket('login', $context),
            );
            $this->callBoolean(fn (): bool => $this->credentials->verifyUnknown($password));
            return null;
        }

        try {
            $identity = AuthenticatedIdentity::fromUser($user);
        } catch (Throwable $failure) {
            throw new AuthenticationServiceUnavailableException([$failure]);
        }

        $identityBucket = $this->configuration->identityRateLimitBucket('login', $identity);
        $identityBucketAllowed = $this->acquireIdentityBucket('login.identity-rate-limit', $identityBucket);

        $passwordValid = $this->callBoolean(fn (): bool => $this->credentials->verify(
            $password,
            $user->authenticationPasswordHash(),
        ));
        $enabled = $this->callBoolean(fn (): bool => $user->authenticationEnabled());
        if (!$passwordValid || !$enabled || !$identityBucketAllowed) {
            return null;
        }

        if ($this->callBoolean(fn (): bool => $this->credentials->needsRehash($user->authenticationPasswordHash()))) {
            $newHash = $this->callString(fn (): string => $this->credentials->hash($password));
            $rehashPersisted = $this->callBoolean(function () use ($user, $newHash, $identity): bool {
                return $this->users->updatePasswordHash($user, $newHash, $identity->version);
            });
            if (!$rehashPersisted) {
                return null;
            }
        }

        try {
            $session->regenerate();
            $session->set($this->configuration->identitySessionKey, $identity->toSessionValue());
            $this->callVoid(function () use ($bucket, $identityBucket): void {
                $this->limiter->reset($bucket);
                $this->limiter->reset($identityBucket);
            });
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

    public function currentIdentity(SessionManagerInterface $session, string $expectedContext): ?AuthenticatedIdentity
    {
        $resolved = $this->resolveCurrent($session, $expectedContext);
        return $resolved['identity'] ?? null;
    }

    public function currentUser(SessionManagerInterface $session, string $expectedContext): ?AuthenticatableInterface
    {
        $resolved = $this->resolveCurrent($session, $expectedContext);
        return $resolved['user'] ?? null;
    }

    public function logout(SessionManagerInterface $session): void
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
    private function resolveCurrent(SessionManagerInterface $session, string $expectedContext): ?array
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

            $user = $this->callUser(fn (): ?AuthenticatableInterface => $this->users->retrieveByIdentity($identity));
            if ($user === null
                || !$user->authenticationEnabled()
                || !$identity->matches($user)
            ) {
                $session->invalidate();
                return null;
            }

            return ['identity' => $identity, 'user' => $user];
        } catch (AuthenticationServiceUnavailableException $failure) {
            throw $failure;
        } catch (Throwable $failure) {
            throw new AuthenticationServiceUnavailableException([$failure]);
        }
    }

    private function callBoolean(Closure $operation): bool
    {
        $result = $this->call($operation);
        if (!is_bool($result)) {
            throw new AuthenticationServiceUnavailableException([
                new \UnexpectedValueException('An authentication adapter returned an invalid result.'),
            ]);
        }
        return $result;
    }

    private function callString(Closure $operation): string
    {
        $result = $this->call($operation);
        if (!is_string($result)) {
            throw new AuthenticationServiceUnavailableException([
                new \UnexpectedValueException('An authentication adapter returned an invalid result.'),
            ]);
        }
        return $result;
    }

    private function callUser(Closure $operation): ?AuthenticatableInterface
    {
        $result = $this->call($operation);
        if ($result !== null && !$result instanceof AuthenticatableInterface) {
            throw new AuthenticationServiceUnavailableException([
                new \UnexpectedValueException('An authentication adapter returned an invalid user.'),
            ]);
        }
        return $result;
    }

    private function callVoid(Closure $operation): void
    {
        $this->call($operation);
    }

    private function acquireIdentityBucket(string $operation, #[\SensitiveParameter] string $bucket): bool
    {
        try {
            return $this->callBoolean(fn (): bool => $this->limiter->acquire($bucket));
        } catch (Throwable $failure) {
            $this->reportIncident($operation, $failure);
            return false;
        }
    }

    private function call(Closure $operation): mixed
    {
        try {
            return $operation();
        } catch (AuthenticationServiceUnavailableException $failure) {
            throw $failure;
        } catch (Throwable $failure) {
            throw new AuthenticationServiceUnavailableException([$failure]);
        }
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

    private static function safeFailureClasses(Throwable $failure): string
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

    private static function assertContext(string $context): void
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
