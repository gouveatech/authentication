<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Config;

use InvalidArgumentException;
use LogicException;

/** Immutable authentication settings. The rate-limit key is intentionally omitted from debug output. */
final class AuthenticationConfiguration
{
    public const IDENTITY_SESSION_KEY = 'gouveatech.authentication.identity';

    private readonly SensitiveKey $bucketKey;

    public function __construct(
        #[\SensitiveParameter] string $rateLimitKey,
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
        $this->bucketKey = new SensitiveKey($rateLimitKey);
    }

    /** Return a stable keyed pseudonym; raw identifiers and tokens never reach the limiter. */
    public function rateLimitBucket(
        string $purpose,
        string $context,
        #[\SensitiveParameter] string $value,
    ): string
    {
        $canonical = self::normalizeIdentifier($value);
        return $this->bucketKey->hmac($purpose . "\0" . $context . "\0" . $canonical);
    }

    /** Rate-limit identity aliases through the canonical identity returned by the application provider. */
    public function identityRateLimitBucket(string $purpose, \GouveaTech\Authentication\Identity\AuthenticatedIdentity $identity): string
    {
        $message = 'resolved-identity' . "\0" . $purpose . "\0"
            . $identity->subject . "\0" . $identity->context . "\0"
            . self::normalizeIdentifier($identity->identifier);

        return $this->bucketKey->hmac($message);
    }

    /** A shared context bucket keeps unresolved identifiers from bypassing the second limiter operation. */
    public function unresolvedIdentityRateLimitBucket(string $purpose, string $context): string
    {
        return $this->bucketKey->hmac('unresolved-identity' . "\0" . $purpose . "\0" . $context);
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

    /** @return never */
    public function __clone(): void
    {
        throw new LogicException('Authentication configuration cannot be cloned.');
    }

    private static function normalizeIdentifier(string $value): string
    {
        $trimmed = preg_replace('/(*UCP)\\A\\s+|\\s+\\z/u', '', $value);
        $normalized = is_string($trimmed) ? $trimmed : trim($value);

        if (class_exists(\Normalizer::class)) {
            $compatibilityForm = \Normalizer::normalize($normalized, \Normalizer::FORM_KC);
            if (is_string($compatibilityForm)) {
                $normalized = $compatibilityForm;
            }
        }

        if (function_exists('mb_convert_case') && defined('MB_CASE_FOLD')) {
            return mb_convert_case($normalized, MB_CASE_FOLD, 'UTF-8');
        }

        return strtolower($normalized);
    }
}
