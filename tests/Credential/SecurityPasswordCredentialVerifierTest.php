<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Credential;

use GouveaTech\Authentication\Credential\SecurityPasswordCredentialVerifier;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\Token\TokenGenerator;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use GouveaTech\Security\Password\PasswordHasher as SecurityPasswordHasher;

final class SecurityPasswordCredentialVerifierTest extends TestCase
{
    public function testHashVerificationAndUnknownAccountWorkUseSecurityPrimitives(): void
    {
        $verifier = new SecurityPasswordCredentialVerifier(new PasswordHasher(), new TokenGenerator());
        $hash = $verifier->hash('long-enough-password');

        self::assertNotSame('long-enough-password', $hash);
        self::assertTrue($verifier->verify('long-enough-password', $hash));
        self::assertFalse($verifier->verify('wrong-password', $hash));
        self::assertFalse($verifier->verifyUnknown('wrong-password'));
        self::assertFalse($verifier->needsRehash($hash));
    }

    public function testEmptyAndOversizedPasswordsAreNotHashed(): void
    {
        $verifier = new SecurityPasswordCredentialVerifier(new PasswordHasher(), new TokenGenerator());

        $this->expectException(InvalidArgumentException::class);
        $verifier->hash(str_repeat('x', 4097));
    }

    public function testBcryptRejectsLongerPasswordsByByteLengthWithoutPrefixCollisions(): void
    {
        $verifier = new SecurityPasswordCredentialVerifier(new PasswordHasher(), new TokenGenerator());
        $hash = $verifier->hash(str_repeat('A', 72));

        self::assertSame('bcrypt', password_get_info($hash)['algoName']);
        self::assertTrue($verifier->isValidPassword(str_repeat('A', 72)));
        self::assertFalse($verifier->isValidPassword(str_repeat('A', 72) . 'x'));
        self::assertFalse($verifier->verify(str_repeat('A', 72) . 'different-tail', $hash));
        self::assertFalse($verifier->verifyUnknown(str_repeat('A', 72) . 'different-tail'));
        self::assertFalse($verifier->isValidPassword(str_repeat('é', 37)));
        self::assertTrue($verifier->isValidPassword(str_repeat('é', 36)));

        $this->expectException(InvalidArgumentException::class);
        $verifier->hash(str_repeat('A', 72) . 'x');
    }

    public function testArgon2idUsesItsConfiguredByteLimitWhenAvailable(): void
    {
        if (!SecurityPasswordHasher::argon2idAvailable()) {
            self::markTestSkipped('Argon2id is not available in this PHP build.');
        }

        $verifier = new SecurityPasswordCredentialVerifier(new PasswordHasher('argon2id'), new TokenGenerator());
        $password = str_repeat('é', 37);
        self::assertTrue($verifier->isValidPassword($password));
        self::assertTrue($verifier->verify($password, $verifier->hash($password)));
    }

    public function testNulBytesAreInvalidForHashAndVerification(): void
    {
        $verifier = new SecurityPasswordCredentialVerifier(new PasswordHasher(), new TokenGenerator());
        self::assertFalse($verifier->isValidPassword("valid\0suffix"));
        self::assertFalse($verifier->verify("valid\0suffix", $verifier->hash('valid-prefix')));
        self::assertFalse($verifier->verifyUnknown("valid\0suffix"));
    }
}
