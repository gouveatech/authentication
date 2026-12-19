<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Security;

use GouveaTech\Authentication\Authentication\AuthenticationManager;
use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticationIncidentReporterInterface;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Recovery\PasswordRecoveryManager;
use GouveaTech\Authentication\Tests\Support\FailingIdentityWriteSessionStore;
use GouveaTech\Authentication\Tests\Support\TestClock;
use GouveaTech\Authentication\Tests\Support\TestDelivery;
use GouveaTech\Authentication\Tests\Support\TestIncidentReporter;
use GouveaTech\Authentication\Tests\Support\TestRateLimiter;
use GouveaTech\Authentication\Tests\Support\TestResetStore;
use GouveaTech\Authentication\Tests\Support\TestSession;
use GouveaTech\Authentication\Tests\Support\TestUser;
use GouveaTech\Authentication\Tests\Support\TestUserProvider;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\Token\TokenGenerator;
use GouveaTech\Session\Clock\SystemClock;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\ClockInterface;
use GouveaTech\Session\SessionManager;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Throwable;

/**
 * @phpstan-type TraceFixture array{
 *     authentication: AuthenticationManager,
 *     recovery: PasswordRecoveryManager,
 *     credentials: CredentialVerifierInterface,
 *     user: TestUser,
 *     users: TestUserProvider,
 *     limiter: TestRateLimiter,
 *     resetStore: TestResetStore,
 *     delivery: TestDelivery,
 *     clock: ClockInterface,
 *     incidents: AuthenticationIncidentReporterInterface,
 *     configuration: AuthenticationConfiguration
 * }
 */
final class AdapterFailureTraceRedactionTest extends TestCase
{
    public function testAuthenticateVerifierFailureRedactsPasswordHashIdentifierAndContext(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $identifier = 'SENTINEL_IDENTIFIER_AUTH_VERIFY';
        $password = 'SENTINEL_PASSWORD_AUTH_VERIFY';
        $passwordHash = 'SENTINEL_HASH_AUTH_VERIFY';
        $context = 'SENTINEL_CONTEXT_AUTH_VERIFY';
        $fixture['user']->id = $identifier;
        $fixture['user']->context = $context;
        $fixture['user']->passwordHash = $passwordHash;
        $fixture['users']->add($fixture['user'], $identifier);
        $authentication = $this->authenticationManager($fixture, new TraceFailingCredentialVerifier('verify'));

        try {
            $authentication->authenticate($identifier, $password, new TestSession(), $context);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes(), 'The adapter exception must remain available for protected diagnostics.');
            $this->assertNoSensitiveTraceValues($failure, [$identifier, $password, $passwordHash, $context]);
        }
    }

    public function testAuthenticateProviderFailureRedactsIdentifierAndContext(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $identifier = 'SENTINEL_IDENTIFIER_AUTH_PROVIDER';
        $password = 'SENTINEL_PASSWORD_AUTH_PROVIDER';
        $context = 'SENTINEL_CONTEXT_AUTH_PROVIDER';
        $fixture['users']->fail = true;

        try {
            $fixture['authentication']->authenticate($identifier, $password, new TestSession(), $context);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$identifier, $password, $context]);
        }
    }

    public function testRealSessionManagerIdentityWriteFailureIsSanitizedAndFailsClosed(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $loginIdentifier = 'SENTINEL_LOGIN_SESSION_WRITE';
        $accountIdentifier = 'SENTINEL_ACCOUNT_SESSION_WRITE';
        $context = 'SENTINEL_TENANT_SESSION_WRITE';
        $version = 'SENTINEL_VERSION_SESSION_WRITE';
        $subject = 'sentinel.subject-session-write';
        $password = 'SENTINEL_PASSWORD_SESSION_WRITE';
        $user = $fixture['user'];
        $user->passwordHash = (new PasswordHasher())->hash($password);
        $user->id = $accountIdentifier;
        $user->context = $context;
        $user->version = $version;
        $user->subject = $subject;
        $fixture['users']->add($user, $loginIdentifier);

        $store = new FailingIdentityWriteSessionStore();
        $session = new SessionManager($store, new SessionConfiguration(), new SystemClock());
        $session->start();

        try {
            $fixture['authentication']->authenticate($loginIdentifier, $password, $session, $context);
            self::fail('A failed identity write must never authenticate the request.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertTrue($store->identityWriteAttempted(), 'The failure must occur at the real SessionManager identity write.');
            $sensitiveValues = [$loginIdentifier, $accountIdentifier, $context, $version, $subject, $password];
            $this->assertNoSensitiveTraceValues($failure, $sensitiveValues);
            self::assertSame('Authentication is temporarily unavailable.', $failure->getMessage());
            $causes = $failure->causes();
            self::assertCount(1, $causes);
            $cause = $causes[0] ?? null;
            self::assertInstanceOf(RuntimeException::class, $cause);
            self::assertSame(
                'Session identity write failed (GouveaTech\\Session\\Exception\\SessionStorageException).',
                $cause->getMessage(),
            );
            self::assertNull($cause->getPrevious());

            $this->assertPrintedSurfaceDoesNotContain(
                static function () use ($failure): void { print_r($failure); },
                $sensitiveValues,
                'exception print_r',
            );
            $this->assertPrintedSurfaceDoesNotContain(
                static function () use ($failure): void { var_dump($failure); },
                $sensitiveValues,
                'exception var_dump',
            );
            $this->assertPrintedSurfaceDoesNotContain(
                static function () use ($failure): void { var_export($failure); },
                $sensitiveValues,
                'exception var_export',
            );
        }

        self::assertTrue($store->identityWriteAttempted());
        self::assertFalse($store->identityWasPersisted());
        self::assertTrue($store->wasDestroyed(), 'The failed login must invalidate and destroy the session.');
        self::assertTrue($session->isInvalidated());
        self::assertFalse($session->isStarted());
    }

    public function testAuthenticateLimiterFailureRedactsDerivedBucket(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $identifier = 'SENTINEL_IDENTIFIER_AUTH_LIMITER';
        $password = 'SENTINEL_PASSWORD_AUTH_LIMITER';
        $context = 'default';
        $bucket = $fixture['configuration']->rateLimitBucket('login', $context, $identifier);
        $fixture['limiter']->fail = true;

        try {
            $fixture['authentication']->authenticate($identifier, $password, new TestSession(), $context);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$identifier, $password, $bucket]);
        }
    }

    public function testAuthenticateRehashFailureRedactsNewHashAndVersion(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $identifier = 'SENTINEL_IDENTIFIER_AUTH_REHASH';
        $password = 'SENTINEL_PASSWORD_AUTH_REHASH';
        $oldHash = 'SENTINEL_OLD_HASH_AUTH_REHASH';
        $newHash = 'SENTINEL_NEW_HASH_AUTH_REHASH';
        $version = 'SENTINEL_VERSION_AUTH_REHASH';
        $context = 'SENTINEL_CONTEXT_AUTH_REHASH';
        $fixture['user']->id = $identifier;
        $fixture['user']->context = $context;
        $fixture['user']->passwordHash = $oldHash;
        $fixture['user']->version = $version;
        $fixture['users']->add($fixture['user'], $identifier);
        $fixture['users']->failRehashUpdate = true;
        $authentication = $this->authenticationManager(
            $fixture,
            new TraceFailingCredentialVerifier('never', $newHash, true),
        );

        try {
            $authentication->authenticate($identifier, $password, new TestSession(), $context);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$identifier, $password, $oldHash, $newHash, $version, $context]);
        }
    }

    public function testRequestProviderFailureRetainsCauseWithoutExposingIdentifier(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $identifier = 'SENTINEL_IDENTIFIER_RECOVERY_PROVIDER';
        $context = 'SENTINEL_CONTEXT_RECOVERY_PROVIDER';
        $fixture['users']->fail = true;

        $fixture['recovery']->request($identifier, $context);

        self::assertInstanceOf(TestIncidentReporter::class, $fixture['incidents']);
        $incidents = $fixture['incidents'];
        self::assertCount(1, $incidents->reported);
        $reported = $incidents->reported[0]['failure'];
        self::assertInstanceOf(AuthenticationServiceUnavailableException::class, $reported);
        self::assertNotEmpty($reported->causes());
        $this->assertNoSensitiveTraceValues($reported, [$identifier, $context]);
    }

    public function testRequestLimiterFailureRedactsIdentifierAndBucket(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $identifier = 'SENTINEL_IDENTIFIER_RECOVERY_LIMITER';
        $bucket = $fixture['configuration']->rateLimitBucket('recovery-request', 'default', $identifier);
        $fixture['limiter']->fail = true;

        try {
            $fixture['recovery']->request($identifier);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$identifier, $bucket]);
        }
    }

    public function testRequestVerifierFailureIsWrappedAndRedacted(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $identifier = 'SENTINEL_IDENTIFIER_RECOVERY_VERIFIER';
        $recovery = $this->recoveryManager($fixture, new TraceFailingCredentialVerifier('verifyUnknown'));

        try {
            $recovery->request($identifier);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$identifier, 'recovery-timing-placeholder']);
        }
    }

    public function testRequestClockFailureRetainsSafeDiagnostic(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures(clock: new TraceFailingClock());
        $identifier = 'SENTINEL_IDENTIFIER_RECOVERY_CLOCK';
        $fixture['users']->add($fixture['user'], $identifier);

        $fixture['recovery']->request($identifier);

        self::assertInstanceOf(TestIncidentReporter::class, $fixture['incidents']);
        $incidents = $fixture['incidents'];
        self::assertCount(1, $incidents->reported);
        $this->assertNoSensitiveTraceValues($incidents->reported[0]['failure'], [$identifier]);
    }

    public function testDeliveryAndReporterFailuresDoNotExposeRecoveryToken(): void
    {
        $this->requirePhp82();
        $reporter = new TraceFailingIncidentReporter();
        $fixture = $this->fixtures(reporter: $reporter);
        $fixture['delivery']->fail = true;
        $logFile = tempnam(sys_get_temp_dir(), 'gtauth-trace-');
        self::assertIsString($logFile);
        $previousErrorLog = ini_get('error_log');
        try {
            ini_set('error_log', $logFile);
            $fixture['recovery']->request('ada@example.test');

            $token = $fixture['delivery']->lastAttemptedToken;
            self::assertNotSame('', $token);
            self::assertNotNull($reporter->reportedFailure);
            self::assertNotNull($reporter->thrownFailure);
            $this->assertNoSensitiveTraceValues($reporter->reportedFailure, [$token]);
            $this->assertNoSensitiveTraceValues($reporter->thrownFailure, [$token]);
            $log = file_get_contents($logFile);
            self::assertIsString($log);
            self::assertStringContainsString('protected diagnostics failed for password-recovery.delivery', $log);
            $this->assertSurfaceDoesNotContain($log, [$token, 'ada@example.test']);
        } finally {
            if ($previousErrorLog !== false) {
                ini_set('error_log', $previousErrorLog);
            }
            unlink($logFile);
        }
    }

    public function testCompleteVerifierFailureRedactsNewPasswordAndToken(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $fixture['recovery']->request('ada@example.test');
        $token = $fixture['delivery']->lastAttemptedToken;
        $newPassword = 'SENTINEL_NEW_PASSWORD_RECOVERY_HASH';
        $passwordHash = 'SENTINEL_NEW_HASH_RECOVERY';
        $recovery = $this->recoveryManager($fixture, new TraceFailingCredentialVerifier('hash', $passwordHash));

        try {
            $recovery->complete($token, $newPassword);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues(
                $failure,
                [$token, hash('sha256', $token), $newPassword, $passwordHash],
            );
        }
    }

    public function testCompleteTokenStoreFailureRedactsDigestAndNewPassword(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $fixture['recovery']->request('ada@example.test');
        $token = $fixture['delivery']->lastAttemptedToken;
        $digest = hash('sha256', $token);
        $newPassword = 'SENTINEL_NEW_PASSWORD_RECOVERY_STORE';
        $fixture['resetStore']->fail = true;

        try {
            $fixture['recovery']->complete($token, $newPassword);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$token, $digest, $newPassword]);
        }
    }

    public function testCompleteProviderFailureRedactsIdentityAndToken(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $fixture['recovery']->request('ada@example.test');
        $token = $fixture['delivery']->lastAttemptedToken;
        $newPassword = 'SENTINEL_NEW_PASSWORD_RECOVERY_PROVIDER';
        $fixture['users']->fail = true;

        try {
            $fixture['recovery']->complete($token, $newPassword);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues(
                $failure,
                [$token, hash('sha256', $token), 'account-123', $newPassword],
            );
        }
    }

    public function testCompleteClockFailureRedactsTokenAndNewPassword(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $fixture['recovery']->request('ada@example.test');
        $token = $fixture['delivery']->lastAttemptedToken;
        $newPassword = 'SENTINEL_NEW_PASSWORD_RECOVERY_CLOCK';
        $recovery = $this->recoveryManager($fixture, $fixture['credentials'], new TraceFailingClock());

        try {
            $recovery->complete($token, $newPassword);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$token, hash('sha256', $token), $newPassword]);
        }
    }

    public function testCompleteLimiterFailureRedactsTokenAndDerivedBucket(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $fixture['recovery']->request('ada@example.test');
        $token = $fixture['delivery']->lastAttemptedToken;
        $newPassword = 'SENTINEL_NEW_PASSWORD_RECOVERY_LIMITER';
        $bucket = $fixture['configuration']->rateLimitBucket(
            'recovery-complete',
            'default',
            hash('sha256', $token),
        );
        $fixture['limiter']->fail = true;

        try {
            $fixture['recovery']->complete($token, $newPassword);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$token, $newPassword, $bucket]);
        }
    }

    public function testCompleteReplacementFailureRedactsHashAndCredentialVersion(): void
    {
        $this->requirePhp82();
        $fixture = $this->fixtures();
        $version = 'SENTINEL_VERSION_RECOVERY_REPLACE';
        $fixture['user']->version = $version;
        $fixture['recovery']->request('ada@example.test');
        $token = $fixture['delivery']->lastAttemptedToken;
        $newPassword = 'SENTINEL_NEW_PASSWORD_RECOVERY_REPLACE';
        $newHash = 'SENTINEL_NEW_HASH_RECOVERY_REPLACE';
        $fixture['users']->failPasswordReplacement = true;
        $recovery = $this->recoveryManager(
            $fixture,
            new TraceFailingCredentialVerifier('never', $newHash),
        );

        try {
            $recovery->complete($token, $newPassword);
            self::fail('Expected an authentication service failure.');
        } catch (AuthenticationServiceUnavailableException $failure) {
            self::assertNotEmpty($failure->causes());
            $this->assertNoSensitiveTraceValues($failure, [$token, hash('sha256', $token), $newPassword, $newHash, $version]);
        }
    }

    /** @phpstan-return TraceFixture */
    private function fixtures(
        ?ClockInterface $clock = null,
        ?AuthenticationIncidentReporterInterface $reporter = null,
    ): array {
        $hasher = new PasswordHasher();
        $credentials = new \GouveaTech\Authentication\Credential\SecurityPasswordCredentialVerifier($hasher, new TokenGenerator());
        $users = new TestUserProvider();
        $user = new TestUser('account-123', $hasher->hash('correct horse battery staple'));
        $users->add($user, 'ada@example.test');
        $limiter = new TestRateLimiter();
        $configuration = new AuthenticationConfiguration(str_repeat('trace-test-secret-', 3));
        $resetStore = new TestResetStore();
        $delivery = new TestDelivery();
        $clock ??= new TestClock();
        $reporter ??= new TestIncidentReporter();
        $authentication = new AuthenticationManager($users, $credentials, $limiter, $configuration, $reporter);
        $recovery = new PasswordRecoveryManager(
            $users,
            $credentials,
            $limiter,
            $resetStore,
            $delivery,
            new TokenGenerator(),
            $clock,
            $configuration,
            $reporter,
        );

        return [
            'authentication' => $authentication,
            'recovery' => $recovery,
            'credentials' => $credentials,
            'user' => $user,
            'users' => $users,
            'limiter' => $limiter,
            'resetStore' => $resetStore,
            'delivery' => $delivery,
            'clock' => $clock,
            'incidents' => $reporter,
            'configuration' => $configuration,
        ];
    }

    /** @phpstan-param TraceFixture $fixture */
    private function authenticationManager(array $fixture, CredentialVerifierInterface $credentials): AuthenticationManager
    {
        return new AuthenticationManager(
            $fixture['users'],
            $credentials,
            $fixture['limiter'],
            $fixture['configuration'],
            $fixture['incidents'],
        );
    }

    /** @phpstan-param TraceFixture $fixture */
    private function recoveryManager(
        array $fixture,
        CredentialVerifierInterface $credentials,
        ?ClockInterface $clock = null,
    ): PasswordRecoveryManager
    {
        return new PasswordRecoveryManager(
            $fixture['users'],
            $credentials,
            $fixture['limiter'],
            $fixture['resetStore'],
            $fixture['delivery'],
            new TokenGenerator(),
            $clock ?? $fixture['clock'],
            $fixture['configuration'],
            $fixture['incidents'],
        );
    }

    /** @param list<string> $sensitiveValues */
    private function assertNoSensitiveTraceValues(Throwable $failure, array $sensitiveValues): void
    {
        /** @var list<Throwable> $pending */
        $pending = [$failure];
        $seen = [];
        while ($pending !== []) {
            $current = array_pop($pending);
            $id = spl_object_id($current);
            if (isset($seen[$id])) {
                continue;
            }
            $seen[$id] = true;
            $this->assertSurfaceDoesNotContain($current->getMessage(), $sensitiveValues);
            $this->assertSurfaceDoesNotContain($current->getTraceAsString(), $sensitiveValues);

            foreach ($current->getTrace() as $frame) {
                if (!isset($frame['args'])) {
                    continue;
                }
                $arguments = $frame['args'];
                $frameName = sprintf('%s%s%s', $frame['class'] ?? '', $frame['type'] ?? '', $frame['function']);
                $this->assertPrintedSurfaceDoesNotContain(static function () use ($arguments): void {
                    print_r($arguments);
                }, $sensitiveValues, $frameName . ' print_r');
                $this->assertPrintedSurfaceDoesNotContain(static function () use ($arguments): void {
                    var_dump($arguments);
                }, $sensitiveValues, $frameName . ' var_dump');
                $this->assertPrintedSurfaceDoesNotContain(static function () use ($arguments): void {
                    var_export($arguments);
                }, $sensitiveValues, $frameName . ' var_export');
                $this->queueThrowableArguments($arguments, $pending);
            }
            if ($current instanceof AuthenticationServiceUnavailableException) {
                foreach ($current->causes() as $cause) {
                    $pending[] = $cause;
                }
            }
            if ($current->getPrevious() !== null) {
                $pending[] = $current->getPrevious();
            }
        }
    }

    /** @param list<string> $sensitiveValues */
    private function assertSurfaceDoesNotContain(string $surface, array $sensitiveValues): void
    {
        foreach ($sensitiveValues as $value) {
            if ($value !== '') {
                self::assertStringNotContainsString($value, $surface, 'Sensitive value appeared in a throwable diagnostic surface.');
            }
        }
    }

    /** @param callable(): void $writer
     * @param list<string> $sensitiveValues
     */
    private function assertPrintedSurfaceDoesNotContain(callable $writer, array $sensitiveValues, string $surfaceName): void
    {
        $found = [];
        $carry = '';
        $overlap = 0;
        foreach ($sensitiveValues as $value) {
            $overlap = max($overlap, strlen($value));
        }
        ob_start(static function (string $chunk) use (&$found, &$carry, $sensitiveValues, $overlap): string {
            $scan = $carry . $chunk;
            foreach ($sensitiveValues as $value) {
                if ($value !== '' && str_contains($scan, $value)) {
                    $found[$value] = true;
                }
            }
            $carry = $overlap > 1 ? substr($scan, -($overlap - 1)) : '';
            return '';
        }, 4096);
        $writer();
        ob_end_flush();
        self::assertSame([], $found, 'Sensitive value appeared in ' . $surfaceName . '.');
    }

    /** @param array<mixed> $arguments
     * @param list<Throwable> $pending
     */
    private function queueThrowableArguments(array $arguments, array &$pending): void
    {
        foreach ($arguments as $argument) {
            if ($argument instanceof Throwable) {
                $pending[] = $argument;
            } elseif (is_array($argument)) {
                $this->queueThrowableArguments($argument, $pending);
            }
        }
    }

    private function requirePhp82(): void
    {
        if (PHP_VERSION_ID < 80200) {
            self::markTestSkipped('PHP 8.2 is required to assert SensitiveParameter trace redaction.');
        }
        self::assertFalse(filter_var(ini_get('zend.exception_ignore_args'), FILTER_VALIDATE_BOOLEAN));
    }
}

final class TraceFailingCredentialVerifier implements CredentialVerifierInterface
{
    public function __construct(
        private readonly string $failingOperation,
        private readonly string $hashResult = 'unused-hash',
        private readonly bool $rehash = false,
    ) {
    }

    public function isValidPassword(#[\SensitiveParameter] string $password): bool
    {
        $this->failIfRequested(__FUNCTION__);
        return true;
    }

    public function hash(#[\SensitiveParameter] string $password): string
    {
        $this->failIfRequested(__FUNCTION__);
        return $this->hashResult;
    }

    public function verify(
        #[\SensitiveParameter] string $password,
        #[\SensitiveParameter] string $passwordHash,
    ): bool {
        $this->failIfRequested(__FUNCTION__);
        return true;
    }

    public function needsRehash(#[\SensitiveParameter] string $passwordHash): bool
    {
        $this->failIfRequested(__FUNCTION__);
        return $this->rehash;
    }

    public function verifyUnknown(#[\SensitiveParameter] string $password): bool
    {
        $this->failIfRequested(__FUNCTION__);
        return false;
    }

    private function failIfRequested(string $operation): void
    {
        if ($operation === $this->failingOperation) {
            throw new RuntimeException('Synthetic adapter failure.');
        }
    }
}

final class TraceFailingClock implements ClockInterface
{
    public function now(): int
    {
        throw new RuntimeException('Synthetic clock failure.');
    }
}

final class TraceFailingIncidentReporter implements AuthenticationIncidentReporterInterface
{
    public ?Throwable $reportedFailure = null;

    public ?Throwable $thrownFailure = null;

    public function report(string $operation, #[\SensitiveParameter] Throwable $failure): void
    {
        $this->reportedFailure = $failure;
        $this->thrownFailure = new RuntimeException('Synthetic reporter failure.');
        throw $this->thrownFailure;
    }
}
