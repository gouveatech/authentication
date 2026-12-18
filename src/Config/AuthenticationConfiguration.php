<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Config;

use Closure;
use InvalidArgumentException;
use LogicException;

/** Immutable authentication settings. The rate-limit key is intentionally omitted from debug output. */
final class AuthenticationConfiguration
{
    public const IDENTITY_SESSION_KEY = 'gouveatech.authentication.identity';

    /** @var Closure(string): string */
    private readonly Closure $bucketSigner;

    public function __construct(
        string $rateLimitKey,
        public readonly int $recoveryTokenLifetimeSeconds = 3600,
        public readonly string $identitySessionKey = self::IDENTITY_SESSION_KEY,
    ) {
        if (strlen($rateLimitKey) < 32) {
            throw new InvalidArgumentException('The authentication rate-limit key must contain at least 32 bytes.');
        }
        if ($recoveryTokenLifetimeSeconds < 60 || $recoveryTokenLifetimeSeconds > 604800) {
            throw new InvalidArgumentException('Password recovery tokens must expire between 60 seconds and 7 days.');
        }
        if (preg_match('/\A[a-zA-Z][a-zA-Z0-9._-]{0,127}\z/D', $identitySessionKey) !== 1) {
            throw new InvalidArgumentException('The authentication session key is invalid.');
        }
        $this->bucketSigner = static fn (string $message): string => hash_hmac('sha256', $message, $rateLimitKey);
    }

    /** Return a stable keyed pseudonym; raw identifiers and tokens never reach the limiter. */
    public function rateLimitBucket(string $purpose, string $context, string $value): string
    {
        $canonical = strtolower(trim($value));
        return ($this->bucketSigner)($purpose . "\0" . $context . "\0" . $canonical);
    }

    /** @return array<string, string|int> */
    public function __debugInfo(): array
    {
        return [
            'recoveryTokenLifetimeSeconds' => $this->recoveryTokenLifetimeSeconds,
            'identitySessionKey' => $this->identitySessionKey,
            'rateLimitKey' => '[redacted]',
        ];
    }

    /** @return never */
    public function __serialize(): array
    {
        throw new LogicException('Authentication configuration contains a secret and cannot be serialized.');
    }
}
