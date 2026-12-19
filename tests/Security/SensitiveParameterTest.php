<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Security;

use GouveaTech\Authentication\Authentication\AuthenticationManager;
use GouveaTech\Authentication\Credential\SecurityPasswordCredentialVerifier;
use GouveaTech\Authentication\Diagnostics\ErrorLogAuthenticationIncidentReporter;
use GouveaTech\Authentication\Contract\AuthenticationIncidentReporterInterface;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Authentication\Contract\PasswordRecoveryDeliveryInterface;
use GouveaTech\Authentication\Contract\PasswordRecoveryServiceInterface;
use GouveaTech\Authentication\Contract\PasswordResetTokenStoreInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Recovery\PasswordRecoveryManager;
use GouveaTech\Authentication\Tests\Support\TestDelivery;
use GouveaTech\Authentication\Tests\Support\TestFixture;
use GouveaTech\Authentication\Tests\Support\TestRateLimiter;
use GouveaTech\Authentication\Tests\Support\TestResetStore;
use GouveaTech\Authentication\Tests\Support\TestSession;
use GouveaTech\Authentication\Tests\Support\TestUserProvider;
use RuntimeException;

final class SensitiveParameterTest extends TestFixture
{
    public function testSecretParametersAreMarkedThroughoutPublicContracts(): void
    {
        $checks = [
            [CredentialVerifierInterface::class, 'hash', [0]],
            [CredentialVerifierInterface::class, 'verify', [0, 1]],
            [CredentialVerifierInterface::class, 'needsRehash', [0]],
            [CredentialVerifierInterface::class, 'verifyUnknown', [0]],
            [AuthenticationServiceInterface::class, 'authenticate', [0, 1]],
            [PasswordRecoveryServiceInterface::class, 'request', [0]],
            [PasswordRecoveryServiceInterface::class, 'complete', [0, 1]],
            [UserProviderInterface::class, 'retrieveByCredentials', [0]],
            [UserProviderInterface::class, 'updatePasswordHash', [1, 2]],
            [UserProviderInterface::class, 'replacePassword', [1, 2]],
            [PasswordResetTokenStoreInterface::class, 'issue', [1]],
            [PasswordResetTokenStoreInterface::class, 'findValid', [0]],
            [PasswordResetTokenStoreInterface::class, 'consume', [0]],
            [PasswordResetTokenStoreInterface::class, 'revokeToken', [0]],
            [PasswordRecoveryDeliveryInterface::class, 'enqueue', [1]],
            [AuthenticationRateLimiterInterface::class, 'acquire', [0]],
            [AuthenticationRateLimiterInterface::class, 'reset', [0]],
            [AuthenticationIncidentReporterInterface::class, 'report', [1]],
            [AuthenticationServiceUnavailableException::class, '__construct', [0]],
            [AuthenticatedIdentity::class, '__construct', [0, 1, 2, 3]],
            [AuthenticatedIdentity::class, 'fromUser', [0]],
            [AuthenticatedIdentity::class, 'fromSessionValue', [0]],
            [AuthenticatedIdentity::class, 'matches', [0]],
            [AuthenticatedIdentity::class, 'validateValue', [0]],
            [AuthenticationManager::class, 'acquireRateLimit', [0]],
            [AuthenticationManager::class, 'resetRateLimitBuckets', [0, 1]],
            [AuthenticationManager::class, 'isValidPassword', [0]],
            [AuthenticationManager::class, 'verifyUnknownPassword', [0]],
            [AuthenticationManager::class, 'verifyPassword', [0, 1]],
            [AuthenticationManager::class, 'passwordNeedsRehash', [0]],
            [AuthenticationManager::class, 'hashPassword', [0]],
            [AuthenticationManager::class, 'retrieveByCredentials', [0, 1]],
            [AuthenticationManager::class, 'retrieveByIdentity', [0]],
            [AuthenticationManager::class, 'identityFromUser', [0]],
            [AuthenticationManager::class, 'userContext', [0]],
            [AuthenticationManager::class, 'userPasswordHash', [0]],
            [AuthenticationManager::class, 'userIsEnabled', [0]],
            [AuthenticationManager::class, 'updatePasswordHash', [0, 1, 2]],
            [AuthenticationManager::class, 'identityMatchesUser', [0, 1]],
            [AuthenticationManager::class, 'serviceUnavailable', [0]],
            [AuthenticationManager::class, 'assertContext', [0]],
            [PasswordRecoveryManager::class, 'acquireRateLimit', [0]],
            [PasswordRecoveryManager::class, 'verifyUnknownPassword', [0]],
            [PasswordRecoveryManager::class, 'isValidPassword', [0]],
            [PasswordRecoveryManager::class, 'hashPassword', [0]],
            [PasswordRecoveryManager::class, 'retrieveByCredentials', [0, 1]],
            [PasswordRecoveryManager::class, 'retrieveByIdentity', [0]],
            [PasswordRecoveryManager::class, 'userIsEnabled', [0]],
            [PasswordRecoveryManager::class, 'userContext', [0]],
            [PasswordRecoveryManager::class, 'identityFromUser', [0]],
            [PasswordRecoveryManager::class, 'identityMatchesUser', [0, 1]],
            [PasswordRecoveryManager::class, 'issueToken', [0, 1]],
            [PasswordRecoveryManager::class, 'enqueueDelivery', [0, 1]],
            [PasswordRecoveryManager::class, 'findValidToken', [0, 2]],
            [PasswordRecoveryManager::class, 'consumeToken', [0, 2]],
            [PasswordRecoveryManager::class, 'revokeToken', [0]],
            [PasswordRecoveryManager::class, 'revokeForIdentity', [0]],
            [PasswordRecoveryManager::class, 'replacePassword', [0, 1, 2]],
            [PasswordRecoveryManager::class, 'serviceUnavailable', [0]],
            [PasswordRecoveryManager::class, 'assertContext', [0]],
        ];

        foreach ($checks as [$class, $method, $parameterIndexes]) {
            $parameters = (new \ReflectionMethod($class, $method))->getParameters();
            foreach ($parameterIndexes as $index) {
                self::assertNotEmpty(
                    $parameters[$index]->getAttributes(\SensitiveParameter::class),
                    sprintf('%s::%s parameter %d must be sensitive.', $class, $method, $index),
                );
            }
        }
    }

    public function testSecretParametersAreMarkedOnPackageImplementationsAndAdapters(): void
    {
        $checks = [
            [AuthenticationManager::class, 'authenticate', [0, 1]],
            [PasswordRecoveryManager::class, 'request', [0]],
            [PasswordRecoveryManager::class, 'complete', [0, 1]],
            [SecurityPasswordCredentialVerifier::class, 'hash', [0]],
            [SecurityPasswordCredentialVerifier::class, 'verify', [0, 1]],
            [SecurityPasswordCredentialVerifier::class, 'needsRehash', [0]],
            [SecurityPasswordCredentialVerifier::class, 'verifyUnknown', [0]],
            [ErrorLogAuthenticationIncidentReporter::class, 'report', [1]],
            [TestUserProvider::class, 'retrieveByCredentials', [0]],
            [TestUserProvider::class, 'replacePassword', [1, 2]],
            [TestRateLimiter::class, 'acquire', [0]],
            [TestResetStore::class, 'issue', [1]],
            [TestResetStore::class, 'findValid', [0]],
            [TestResetStore::class, 'consume', [0]],
            [TestResetStore::class, 'revokeToken', [0]],
            [TestDelivery::class, 'enqueue', [1]],
            [UserProviderInterface::class, 'retrieveByCredentials', [0, 1]],
            [UserProviderInterface::class, 'retrieveByIdentity', [0]],
            [UserProviderInterface::class, 'updatePasswordHash', [0, 1, 2]],
            [UserProviderInterface::class, 'replacePassword', [0, 1, 2]],
            [PasswordResetTokenStoreInterface::class, 'issue', [0, 1]],
            [PasswordResetTokenStoreInterface::class, 'findValid', [0, 2]],
            [PasswordResetTokenStoreInterface::class, 'consume', [0, 2]],
            [PasswordResetTokenStoreInterface::class, 'revokeFor', [0]],
            [PasswordRecoveryDeliveryInterface::class, 'enqueue', [0, 1]],
            [AuthenticationServiceInterface::class, 'authenticate', [0, 1, 2, 3]],
            [AuthenticationServiceInterface::class, 'currentIdentity', [0, 1]],
            [AuthenticationServiceInterface::class, 'currentUser', [0, 1]],
            [AuthenticationServiceInterface::class, 'logout', [0]],
            [PasswordRecoveryServiceInterface::class, 'request', [0, 1]],
            [PasswordRecoveryServiceInterface::class, 'complete', [0, 1, 2]],
        ];

        foreach ($checks as [$class, $method, $parameterIndexes]) {
            $parameters = (new \ReflectionMethod($class, $method))->getParameters();
            foreach ($parameterIndexes as $index) {
                self::assertNotEmpty(
                    $parameters[$index]->getAttributes(\SensitiveParameter::class),
                    sprintf('%s::%s parameter %d must be sensitive.', $class, $method, $index),
                );
            }
        }
    }

    public function testPasswordIsRedactedFromWrappedExceptionTraceOnPhp82AndLater(): void
    {
        if (PHP_VERSION_ID < 80200) {
            self::markTestSkipped('SensitiveParameter redacts stack arguments starting with PHP 8.2.');
        }

        $secret = 'SuperSecretPw1-Trace';
        $verifier = new class implements CredentialVerifierInterface {
            public function isValidPassword(#[\SensitiveParameter] string $password): bool
            {
                return true;
            }

            public function hash(#[\SensitiveParameter] string $password): string
            {
                return 'unused';
            }

            public function verify(
                #[\SensitiveParameter] string $password,
                #[\SensitiveParameter] string $passwordHash,
            ): bool {
                throw new RuntimeException('Synthetic verifier failure.');
            }

            public function needsRehash(#[\SensitiveParameter] string $passwordHash): bool
            {
                return false;
            }

            public function verifyUnknown(#[\SensitiveParameter] string $password): bool
            {
                return false;
            }
        };
        $authentication = new AuthenticationManager(
            $this->users,
            $verifier,
            $this->limiter,
            $this->configuration,
            $this->incidents,
        );

        try {
            $authentication->authenticate('ada@example.test', $secret, new TestSession());
            self::fail('Expected a safe authentication availability failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            self::assertStringNotContainsString($secret, var_export($failure->causes()[0]->getTrace(), true));
        }
    }
}
