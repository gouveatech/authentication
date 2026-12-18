<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Credential;

use GouveaTech\Authentication\Credential\SecurityPasswordCredentialVerifier;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\Token\TokenGenerator;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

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
}
