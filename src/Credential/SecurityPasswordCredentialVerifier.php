<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Credential;

use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\Token\TokenGenerator;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** Adapts the published Security password and token primitives. */
final class SecurityPasswordCredentialVerifier implements CredentialVerifierInterface
{
    private readonly string $dummyHash;

    private readonly int $maximumPasswordBytes;

    public function __construct(PasswordHasher $hasher, TokenGenerator $tokens)
    {
        $this->hasher = $hasher;
        $this->dummyHash = $this->hashWithSecurity($tokens->hex());
        $algorithm = password_get_info($this->dummyHash)['algoName'];
        $this->maximumPasswordBytes = $algorithm === 'bcrypt' ? 72 : 4096;
    }

    private readonly PasswordHasher $hasher;

    public function isValidPassword(#[\SensitiveParameter] string $password): bool
    {
        return $password !== ''
            && strlen($password) <= $this->maximumPasswordBytes
            && !str_contains($password, "\0");
    }

    public function hash(#[\SensitiveParameter] string $password): string
    {
        self::assertUsablePassword($password);
        return $this->hashWithSecurity($password);
    }

    public function verify(
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] string $passwordHash,
    ): bool
    {
        if (!$this->isValidPassword($password) || $passwordHash === '') {
            $this->verifyWithSecurity('invalid-credential-placeholder', $this->dummyHash);
            return false;
        }

        return $this->verifyWithSecurity($password, $passwordHash);
    }

    public function needsRehash(#[\SensitiveParameter] string $passwordHash): bool
    {
        if ($passwordHash === '') {
            return true;
        }

        try {
            return $this->hasher->needsRehash($passwordHash);
        } catch (Throwable $failure) {
            throw new RuntimeException('Password rehash check failed (' . $failure::class . ').');
        }
    }

    public function verifyUnknown(#[\SensitiveParameter] string $password): bool
    {
        $candidate = $this->isValidPassword($password) ? $password : 'invalid-credential-placeholder';
        return $this->verifyWithSecurity($candidate, $this->dummyHash);
    }

    private function assertUsablePassword(#[\SensitiveParameter] string $password): void
    {
        if (!$this->isValidPassword($password)) {
            throw new InvalidArgumentException(sprintf(
                'Passwords must contain between 1 and %d bytes and must not contain a NUL byte.',
                $this->maximumPasswordBytes,
            ));
        }
    }

    private function hashWithSecurity(#[\SensitiveParameter] string $password): string
    {
        try {
            return $this->hasher->hash($password);
        } catch (Throwable $failure) {
            // Security v0.1.0 does not redact this parameter in its own stack frame.
            throw new RuntimeException('Password hashing failed (' . $failure::class . ').');
        }
    }

    private function verifyWithSecurity(
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] string $passwordHash,
    ): bool {
        try {
            return $this->hasher->verify($password, $passwordHash);
        } catch (Throwable $failure) {
            // Do not preserve the external exception as previous: its trace may contain the password or hash.
            throw new RuntimeException('Password verification failed (' . $failure::class . ').');
        }
    }
}
