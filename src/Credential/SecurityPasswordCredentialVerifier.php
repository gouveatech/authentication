<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Credential;

use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\Token\TokenGenerator;
use InvalidArgumentException;

/** Adapts the published Security password and token primitives. */
final class SecurityPasswordCredentialVerifier implements CredentialVerifierInterface
{
    private readonly string $dummyHash;

    public function __construct(PasswordHasher $hasher, TokenGenerator $tokens)
    {
        $this->hasher = $hasher;
        $this->dummyHash = $hasher->hash($tokens->hex());
    }

    private readonly PasswordHasher $hasher;

    public function hash(string $password): string
    {
        self::assertUsablePassword($password);
        return $this->hasher->hash($password);
    }

    public function verify(string $password, string $passwordHash): bool
    {
        if (!self::usablePassword($password) || $passwordHash === '') {
            $this->hasher->verify('invalid-credential-placeholder', $this->dummyHash);
            return false;
        }

        return $this->hasher->verify($password, $passwordHash);
    }

    public function needsRehash(string $passwordHash): bool
    {
        if ($passwordHash === '') {
            return true;
        }

        return $this->hasher->needsRehash($passwordHash);
    }

    public function verifyUnknown(string $password): bool
    {
        $candidate = self::usablePassword($password) ? $password : 'invalid-credential-placeholder';
        return $this->hasher->verify($candidate, $this->dummyHash);
    }

    private static function assertUsablePassword(string $password): void
    {
        if (!self::usablePassword($password)) {
            throw new InvalidArgumentException('Passwords must contain between 1 and 4096 bytes.');
        }
    }

    private static function usablePassword(string $password): bool
    {
        return $password !== '' && strlen($password) <= 4096;
    }
}
