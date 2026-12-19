<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Recovery;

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

    public function request(
        #[\SensitiveParameter] string $identifier,
        #[\SensitiveParameter] string $context = 'default',
    ): void
    {
        self::assertContext($context);
        $bucketValue = strlen($identifier) <= 1024 ? $identifier : 'oversize:' . hash('sha256', $identifier);
        $bucket = $this->configuration->rateLimitBucket('recovery-request', $context, $bucketValue);
        if (!$this->acquireRateLimit($bucket)) {
            return;
        }

        // Keep a common password-hash operation before user lookup.
        $this->verifyUnknownPassword('recovery-timing-placeholder');
        if (trim($identifier) === '' || strlen($identifier) > 1024) {
            return;
        }

        try {
            $user = $this->retrieveByCredentials($identifier, $context);
            if ($user === null) {
                $this->acquireRateLimit(
                    $this->configuration->unresolvedIdentityRateLimitBucket('recovery-request', $context),
                );
                return;
            }
            $identity = $this->identityFromUser($user);
            $identityBucket = $this->configuration->identityRateLimitBucket('recovery-request', $identity);
            if (!$this->acquireRateLimit($identityBucket)) {
                return;
            }
            if (!$this->userIsEnabled($user)
                || $this->userContext($user) !== $context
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
            $this->issueToken($identity, $digest, $expiresAt);
        } catch (Throwable $failure) {
            $this->reportIncident('password-recovery.request', $failure);
            return;
        }

        try {
            $this->enqueueDelivery($user, $token, $expiresAt);
        } catch (Throwable $deliveryFailure) {
            $causes = [$deliveryFailure];
            try {
                $this->revokeToken($digest);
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
        #[\SensitiveParameter] string $context = 'default',
    ): bool {
        self::assertContext($context);
        $tokenIsBounded = strlen($token) <= 1024;
        $digest = hash('sha256', substr($token, 0, 1024));
        $bucketValue = $tokenIsBounded ? $digest : 'oversize:' . $digest;
        $tokenBucket = $this->configuration->rateLimitBucket('recovery-complete', $context, $bucketValue);
        if (!$this->acquireRateLimit($tokenBucket)) {
            return false;
        }
        if (strlen($token) !== 43
            || preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $token) !== 1
            || !$this->isValidPassword($newPassword)
        ) {
            return false;
        }

        $now = $this->currentTime();
        $identity = $this->findValidToken($digest, $now, $context);
        if ($identity === null || $identity->context !== $context) {
            return false;
        }

        $identityBucket = $this->configuration->identityRateLimitBucket('recovery-complete', $identity);
        if (!$this->acquireRateLimit($identityBucket)) {
            return false;
        }

        $user = $this->retrieveByIdentity($identity);
        if ($user === null
            || !$this->userIsEnabled($user)
            || !$this->identityMatchesUser($identity, $user)
        ) {
            return false;
        }

        // Validate and hash before consuming the one-use token so a hash failure is retryable.
        $newHash = $this->hashPassword($newPassword);
        $consumedIdentity = $this->consumeToken($digest, $now, $context);
        if ($consumedIdentity === null
            || $identity->toSessionValue() !== $consumedIdentity->toSessionValue()
        ) {
            return false;
        }

        // The provider's version compare-and-swap is the final concurrency guard.
        $this->revokeForIdentity($identity);

        return $this->replacePassword($user, $newHash, $identity->version);
    }

    private function acquireRateLimit(#[\SensitiveParameter] string $bucket): bool
    {
        try {
            return $this->limiter->acquire($bucket);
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

    private function isValidPassword(#[\SensitiveParameter] string $password): bool
    {
        try {
            return $this->credentials->isValidPassword($password);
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

    private function userIsEnabled(#[\SensitiveParameter] AuthenticatableInterface $user): bool
    {
        try {
            return $user->authenticationEnabled();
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

    private function identityFromUser(#[\SensitiveParameter] AuthenticatableInterface $user): AuthenticatedIdentity
    {
        try {
            return AuthenticatedIdentity::fromUser($user);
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

    private function issueToken(
        #[\SensitiveParameter] AuthenticatedIdentity $identity,
        #[\SensitiveParameter] string $digest,
        int $expiresAt,
    ): void {
        try {
            $this->tokens->issue($identity, $digest, $expiresAt);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function enqueueDelivery(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $token,
        int $expiresAt,
    ): void {
        $this->delivery->enqueue($user, $token, $expiresAt);
    }

    private function findValidToken(
        #[\SensitiveParameter] string $digest,
        int $now,
        #[\SensitiveParameter] string $context,
    ): ?AuthenticatedIdentity {
        try {
            return $this->tokens->findValid($digest, $now, $context);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function consumeToken(
        #[\SensitiveParameter] string $digest,
        int $now,
        #[\SensitiveParameter] string $context,
    ): ?AuthenticatedIdentity {
        try {
            return $this->tokens->consume($digest, $now, $context);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function revokeToken(#[\SensitiveParameter] string $digest): void
    {
        try {
            $this->tokens->revokeToken($digest);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function revokeForIdentity(#[\SensitiveParameter] AuthenticatedIdentity $identity): void
    {
        try {
            $this->tokens->revokeFor($identity);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function replacePassword(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool {
        try {
            return $this->users->replacePassword($user, $passwordHash, $expectedVersion);
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
    }

    private function currentTime(): int
    {
        try {
            $now = $this->clock->now();
        } catch (Throwable $failure) {
            throw self::serviceUnavailable($failure);
        }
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

    private static function serviceUnavailable(#[\SensitiveParameter] Throwable $failure): AuthenticationServiceUnavailableException
    {
        return $failure instanceof AuthenticationServiceUnavailableException
            ? $failure
            : new AuthenticationServiceUnavailableException([$failure]);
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
