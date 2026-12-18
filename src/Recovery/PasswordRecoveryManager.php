<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Recovery;

use Closure;
use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticationIncidentReporterInterface;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticatableInterface;
use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Authentication\Contract\PasswordRecoveryDeliveryInterface;
use GouveaTech\Authentication\Contract\PasswordRecoveryServiceInterface;
use GouveaTech\Authentication\Contract\PasswordResetTokenStoreInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Security\Token\TokenGenerator;
use GouveaTech\Session\Contract\ClockInterface;
use Throwable;

/** Password recovery with keyed rate-limit buckets and one-use digest-only tokens. */
final class PasswordRecoveryManager implements PasswordRecoveryServiceInterface
{
    public function __construct(
        private readonly UserProviderInterface $users,
        private readonly CredentialVerifierInterface $credentials,
        private readonly AuthenticationRateLimiterInterface $limiter,
        private readonly PasswordResetTokenStoreInterface $tokens,
        private readonly PasswordRecoveryDeliveryInterface $delivery,
        private readonly TokenGenerator $tokenGenerator,
        private readonly ClockInterface $clock,
        private readonly AuthenticationConfiguration $configuration,
        private readonly AuthenticationIncidentReporterInterface $incidents,
    ) {
    }

    public function request(#[\SensitiveParameter] string $identifier, string $context = 'default'): void
    {
        self::assertContext($context);
        $bucketValue = strlen($identifier) <= 1024 ? $identifier : 'oversize:' . hash('sha256', $identifier);
        $bucket = $this->configuration->rateLimitBucket('recovery-request', $context, $bucketValue);
        if (!$this->callBoolean(fn (): bool => $this->limiter->acquire($bucket))) {
            return;
        }

        // Keep a common password-hash operation before user lookup.
        $this->callBoolean(fn (): bool => $this->credentials->verifyUnknown('recovery-timing-placeholder'));
        if (trim($identifier) === '' || strlen($identifier) > 1024) {
            return;
        }

        try {
            $user = $this->callUser(fn (): ?AuthenticatableInterface => $this->users->retrieveByCredentials($identifier, $context));
            if ($user === null) {
                $this->callBoolean(fn (): bool => $this->limiter->acquire(
                    $this->configuration->unresolvedIdentityRateLimitBucket('recovery-request', $context),
                ));
                return;
            }
            $identity = AuthenticatedIdentity::fromUser($user);
            $identityBucket = $this->configuration->identityRateLimitBucket('recovery-request', $identity);
            if (!$this->callBoolean(fn (): bool => $this->limiter->acquire($identityBucket))) {
                return;
            }
            if (!$this->callBoolean(fn (): bool => $user->authenticationEnabled())
                || $this->callString(fn (): string => $user->authenticationContext()) !== $context
            ) {
                return;
            }

            $token = $this->tokenGenerator->urlSafe();
            $now = $this->currentTime();
            if ($now > PHP_INT_MAX - $this->configuration->recoveryTokenLifetimeSeconds) {
                throw new \RuntimeException('The authentication clock is outside the supported range.');
            }
            $expiresAt = $now + $this->configuration->recoveryTokenLifetimeSeconds;
            $digest = hash('sha256', $token);
            $this->tokens->issue($identity, $digest, $expiresAt);
        } catch (Throwable $failure) {
            $this->reportIncident('password-recovery.request', $failure);
            return;
        }

        try {
            $this->delivery->enqueue($user, $token, $expiresAt);
        } catch (Throwable $deliveryFailure) {
            $causes = [$deliveryFailure];
            try {
                $this->tokens->revokeToken($digest);
            } catch (Throwable $revokeFailure) {
                $causes[] = $revokeFailure;
            }
            $this->reportIncident(
                'password-recovery.delivery',
                new AuthenticationServiceUnavailableException($causes),
            );
        }
    }

    public function complete(
        #[\SensitiveParameter] string $token,
        #[\SensitiveParameter] string $newPassword,
        string $context = 'default',
    ): bool {
        self::assertContext($context);
        $tokenIsBounded = strlen($token) <= 1024;
        $digest = hash('sha256', substr($token, 0, 1024));
        $bucketValue = $tokenIsBounded ? $digest : 'oversize:' . $digest;
        $tokenBucket = $this->configuration->rateLimitBucket('recovery-complete', $context, $bucketValue);
        if (!$this->callBoolean(fn (): bool => $this->limiter->acquire($tokenBucket))) {
            return false;
        }
        if (strlen($token) !== 43
            || preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $token) !== 1
            || !$this->callBoolean(fn (): bool => $this->credentials->isValidPassword($newPassword))
        ) {
            return false;
        }

        $now = $this->currentTime();
        $identity = $this->callIdentity(fn (): ?AuthenticatedIdentity => $this->tokens->findValid($digest, $now, $context));
        if ($identity === null || $identity->context !== $context) {
            return false;
        }

        $identityBucket = $this->configuration->identityRateLimitBucket('recovery-complete', $identity);
        if (!$this->callBoolean(fn (): bool => $this->limiter->acquire($identityBucket))) {
            return false;
        }

        $user = $this->callUser(fn (): ?AuthenticatableInterface => $this->users->retrieveByIdentity($identity));
        if ($user === null
            || !$this->callBoolean(fn (): bool => $user->authenticationEnabled())
            || !$this->callBoolean(fn (): bool => $identity->matches($user))
        ) {
            return false;
        }

        // Validate and hash before consuming the one-use token so a hash failure is retryable.
        $newHash = $this->callString(fn (): string => $this->credentials->hash($newPassword));
        $consumedIdentity = $this->callIdentity(
            fn (): ?AuthenticatedIdentity => $this->tokens->consume($digest, $now, $context),
        );
        if ($consumedIdentity === null
            || $identity->toSessionValue() !== $consumedIdentity->toSessionValue()
        ) {
            return false;
        }

        // The provider's version compare-and-swap is the final concurrency guard.
        $this->callVoid(function () use ($identity): void {
            $this->tokens->revokeFor($identity);
        });

        return $this->callBoolean(function () use ($user, $newHash, $identity): bool {
            return $this->users->replacePassword($user, $newHash, $identity->version);
        });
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

    private function callInteger(Closure $operation): int
    {
        $result = $this->call($operation);
        if (!is_int($result)) {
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

    private function callIdentity(Closure $operation): ?AuthenticatedIdentity
    {
        $result = $this->call($operation);
        if ($result !== null && !$result instanceof AuthenticatedIdentity) {
            throw new AuthenticationServiceUnavailableException([
                new \UnexpectedValueException('An authentication adapter returned an invalid identity.'),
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

    private function currentTime(): int
    {
        $now = $this->callInteger(fn (): int => $this->clock->now());
        if ($now < 0) {
            throw new AuthenticationServiceUnavailableException([
                new \UnexpectedValueException('The authentication clock returned an invalid time.'),
            ]);
        }
        return $now;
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
                // Preserve the uniform public result if the emergency channel is also unavailable.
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
