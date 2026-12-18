<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Recovery;

use Closure;
use GouveaTech\Authentication\Config\AuthenticationConfiguration;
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
    ) {
    }

    public function request(string $identifier, string $context = 'default'): void
    {
        self::assertContext($context);
        $bucketValue = strlen($identifier) <= 1024 ? $identifier : 'oversize:' . hash('sha256', $identifier);
        $bucket = $this->configuration->rateLimitBucket('recovery-request', $context, $bucketValue);
        if (!$this->callBoolean(fn (): bool => $this->limiter->acquire($bucket))) {
            return;
        }

        // Do the same password-hash verification work for every lookup outcome.
        $this->callBoolean(fn (): bool => $this->credentials->verifyUnknown('recovery-timing-placeholder'));
        if (trim($identifier) === '' || strlen($identifier) > 1024) {
            return;
        }
        $user = $this->callUser(fn (): ?AuthenticatableInterface => $this->users->retrieveByCredentials($identifier, $context));
        if ($user === null
            || !$this->callBoolean(fn (): bool => $user->authenticationEnabled())
            || $this->callString(fn (): string => $user->authenticationContext()) !== $context
        ) {
            return;
        }

        try {
            $identity = AuthenticatedIdentity::fromUser($user);
            $token = $this->tokenGenerator->urlSafe();
            $now = $this->currentTime();
            if ($now > PHP_INT_MAX - $this->configuration->recoveryTokenLifetimeSeconds) {
                throw new \RuntimeException('The authentication clock is outside the supported range.');
            }
            $expiresAt = $now + $this->configuration->recoveryTokenLifetimeSeconds;
            $digest = hash('sha256', $token);
            $this->tokens->issue($identity, $digest, $expiresAt);
        } catch (Throwable $failure) {
            throw new AuthenticationServiceUnavailableException([$failure]);
        }

        try {
            $this->delivery->enqueue($user, $token, $expiresAt);
        } catch (Throwable $deliveryFailure) {
            $causes = [$deliveryFailure];
            try {
                $this->tokens->revokeFor($identity);
            } catch (Throwable $revokeFailure) {
                $causes[] = $revokeFailure;
            }
            throw new AuthenticationServiceUnavailableException($causes);
        }
    }

    public function complete(string $token, string $newPassword, string $context = 'default'): bool
    {
        self::assertContext($context);
        $tokenIsBounded = strlen($token) <= 1024;
        $digest = hash('sha256', substr($token, 0, 1024));
        $bucketValue = $tokenIsBounded ? $digest : 'oversize:' . $digest;
        $bucket = $this->configuration->rateLimitBucket('recovery-complete', $context, $bucketValue);
        if (!$this->callBoolean(fn (): bool => $this->limiter->acquire($bucket))) {
            return false;
        }
        if ($newPassword === '' || strlen($newPassword) > 4096 || strlen($token) !== 43
            || preg_match('/\A[A-Za-z0-9_-]{43}\z/D', $token) !== 1
        ) {
            return false;
        }

        $now = $this->currentTime();
        $identity = $this->callIdentity(fn (): ?AuthenticatedIdentity => $this->tokens->consume($digest, $now, $context));
        if ($identity === null || $identity->context !== $context) {
            return false;
        }

        $user = $this->callUser(fn (): ?AuthenticatableInterface => $this->users->retrieveByIdentity($identity));
        if ($user === null
            || !$this->callBoolean(fn (): bool => $user->authenticationEnabled())
            || !$this->callBoolean(fn (): bool => $identity->matches($user))
        ) {
            return false;
        }

        $newHash = $this->callString(fn (): string => $this->credentials->hash($newPassword));
        // Revoke any parallel reset tokens before changing the credential. The current token is already consumed.
        $this->callVoid(function () use ($identity): void {
            $this->tokens->revokeFor($identity);
        });
        $this->callVoid(function () use ($user, $newHash): void {
            $this->users->replacePassword($user, $newHash);
        });

        return true;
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
