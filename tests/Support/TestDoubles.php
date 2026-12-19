<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Support;

use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticationIncidentReporterInterface;
use GouveaTech\Authentication\Contract\AuthenticationContextResolverInterface;
use GouveaTech\Authentication\Contract\AuthenticatableInterface;
use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Authentication\Contract\PasswordRecoveryDeliveryInterface;
use GouveaTech\Authentication\Contract\PasswordResetTokenStoreInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Session\Contract\SessionManagerInterface;
use Psr\Http\Message\ServerRequestInterface;
use Throwable;

final class TestUser implements AuthenticatableInterface
{
    public function __construct(
        public string $id,
        public string $passwordHash,
        public string $context = 'default',
        public string $version = '1',
        public bool $enabled = true,
        public string $subject = 'user',
    ) {
    }

    public function authenticationSubject(): string
    {
        return $this->subject;
    }

    public function authenticationIdentifier(): string
    {
        return $this->id;
    }

    public function authenticationContext(): string
    {
        return $this->context;
    }

    public function authenticationPasswordHash(): string
    {
        return $this->passwordHash;
    }

    public function authenticationVersion(): string
    {
        return $this->version;
    }

    public function authenticationEnabled(): bool
    {
        return $this->enabled;
    }
}

final class TestUserProvider implements UserProviderInterface
{
    /** @var array<string, TestUser> */
    public array $users = [];

    public bool $fail = false;

    public int $credentialLookups = 0;

    public int $identityLookups = 0;

    public int $rehashUpdates = 0;

    public bool $failRehashUpdate = false;

    public bool $failPasswordReplacement = false;

    public function add(TestUser $user, ?string $login = null): void
    {
        $this->users[$login ?? $user->id] = $user;
    }

    public function retrieveByCredentials(
        #[\SensitiveParameter] string $identifier,
        #[\SensitiveParameter] string $context,
    ): ?AuthenticatableInterface
    {
        $this->credentialLookups++;
        if ($this->fail) {
            throw new \RuntimeException('private provider detail');
        }
        $user = $this->users[$identifier] ?? null;
        return $user instanceof TestUser && $user->context === $context ? $user : null;
    }

    public function retrieveByIdentity(#[\SensitiveParameter] AuthenticatedIdentity $identity): ?AuthenticatableInterface
    {
        $this->identityLookups++;
        if ($this->fail) {
            throw new \RuntimeException('private provider detail');
        }
        foreach ($this->users as $user) {
            if ($identity->subject === $user->subject
                && $identity->identifier === $user->id
                && $identity->context === $user->context
            ) {
                return $user;
            }
        }
        return null;
    }

    public function updatePasswordHash(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool
    {
        if ($this->failRehashUpdate) {
            throw new \RuntimeException('private provider detail');
        }
        if (!$user instanceof TestUser) {
            throw new \RuntimeException('Unknown test user.');
        }
        $stored = $this->storedUser($user);
        if ($stored === null || $stored->version !== $expectedVersion) {
            return false;
        }
        $this->rehashUpdates++;
        $stored->passwordHash = $passwordHash;
        return true;
    }

    public function replacePassword(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool
    {
        if ($this->failPasswordReplacement) {
            throw new \RuntimeException('private provider detail');
        }
        if (!$user instanceof TestUser) {
            throw new \RuntimeException('Unknown test user.');
        }
        $stored = $this->storedUser($user);
        if ($stored === null || $stored->version !== $expectedVersion) {
            return false;
        }
        $stored->passwordHash = $passwordHash;
        $stored->version = (string) ((int) $stored->version + 1);
        return true;
    }

    private function storedUser(TestUser $user): ?TestUser
    {
        foreach ($this->users as $candidate) {
            if ($candidate->subject === $user->subject
                && $candidate->id === $user->id
                && $candidate->context === $user->context
            ) {
                return $candidate;
            }
        }

        return null;
    }
}

final class TestRateLimiter implements AuthenticationRateLimiterInterface
{
    /** @var list<string> */
    public array $acquired = [];

    /** @var list<string> */
    public array $reset = [];

    public bool $allowed = true;

    public bool $fail = false;

    public bool $failReset = false;

    public function acquire(#[\SensitiveParameter] string $bucket): bool
    {
        if ($this->fail) {
            throw new \RuntimeException('private limiter detail');
        }
        $this->acquired[] = $bucket;
        return $this->allowed;
    }

    public function reset(#[\SensitiveParameter] string $bucket): void
    {
        if ($this->fail || $this->failReset) {
            throw new \RuntimeException('private limiter detail');
        }
        $this->reset[] = $bucket;
    }
}

final class TestSession implements SessionManagerInterface
{
    /** @var array<string, mixed> */
    public array $values = [];

    public int $regenerations = 0;

    public bool $invalidated = false;

    public bool $started = false;

    public bool $failSet = false;

    private string $sessionId = 'test-session-id';

    public function start(?string $requestedSessionId = null): void
    {
        $this->started = true;
        if ($requestedSessionId !== null) {
            $this->sessionId = $requestedSessionId;
        }
    }

    public function isStarted(): bool
    {
        return $this->started;
    }

    public function isInvalidated(): bool
    {
        return $this->invalidated;
    }

    public function id(): string
    {
        $this->started = true;
        return $this->sessionId;
    }

    public function has(string $key): bool
    {
        $this->started = true;
        return array_key_exists($key, $this->values);
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $this->started = true;
        return $this->values[$key] ?? $default;
    }

    public function set(string $key, mixed $value): void
    {
        $this->started = true;
        if ($this->failSet) {
            throw new \RuntimeException('private session detail');
        }
        $this->values[$key] = $value;
    }

    public function remove(string $key): void
    {
        unset($this->values[$key]);
    }

    public function regenerate(): void
    {
        $this->started = true;
        if ($this->invalidated) {
            throw new \RuntimeException('session invalidated');
        }
        $this->regenerations++;
        $this->sessionId = 'rotated-session-id';
    }

    public function invalidate(): void
    {
        $this->started = true;
        $this->values = [];
        $this->invalidated = true;
    }

    public function abort(): void
    {
        $this->values = [];
    }

    public function close(): void
    {
    }
}

final class TestClock implements \GouveaTech\Session\Contract\ClockInterface
{
    public function __construct(public int $time = 1_800_000_000)
    {
    }

    public function now(): int
    {
        return $this->time;
    }
}

final class TestResetStore implements PasswordResetTokenStoreInterface
{
    /** @var array<string, array{identity: AuthenticatedIdentity, expiresAt: int}> */
    public array $records = [];

    public bool $fail = false;

    public bool $suspendAfterConsume = false;

    public function issue(
        #[\SensitiveParameter] AuthenticatedIdentity $identity,
        #[\SensitiveParameter] string $tokenDigest,
        int $expiresAt,
    ): void
    {
        if ($this->fail) {
            throw new \RuntimeException('private token storage detail');
        }
        $this->revokePendingForAccount($identity);
        $this->records[$tokenDigest] = ['identity' => $identity, 'expiresAt' => $expiresAt];
    }

    public function findValid(
        #[\SensitiveParameter] string $tokenDigest,
        int $now,
        #[\SensitiveParameter] string $expectedContext,
    ): ?AuthenticatedIdentity {
        if ($this->fail) {
            throw new \RuntimeException('private token storage detail');
        }
        $record = $this->records[$tokenDigest] ?? null;
        if ($record === null || $record['expiresAt'] <= $now || $record['identity']->context !== $expectedContext) {
            return null;
        }
        return $record['identity'];
    }

    public function consume(
        #[\SensitiveParameter] string $tokenDigest,
        int $now,
        #[\SensitiveParameter] string $expectedContext,
    ): ?AuthenticatedIdentity
    {
        if ($this->fail) {
            throw new \RuntimeException('private token storage detail');
        }
        $record = $this->records[$tokenDigest] ?? null;
        if ($record === null || $record['expiresAt'] <= $now || $record['identity']->context !== $expectedContext) {
            return null;
        }
        unset($this->records[$tokenDigest]);
        if ($this->suspendAfterConsume && \Fiber::getCurrent() !== null) {
            \Fiber::suspend('token-consumed');
        }
        return $record['identity'];
    }

    public function revokeFor(#[\SensitiveParameter] AuthenticatedIdentity $identity): void
    {
        if ($this->fail) {
            throw new \RuntimeException('private token storage detail');
        }
        foreach ($this->records as $digest => $record) {
            if ($record['identity']->subject === $identity->subject
                && $record['identity']->identifier === $identity->identifier
                && $record['identity']->context === $identity->context
                && $record['identity']->version === $identity->version
            ) {
                unset($this->records[$digest]);
            }
        }
    }

    public function revokeToken(#[\SensitiveParameter] string $tokenDigest): void
    {
        if ($this->fail) {
            throw new \RuntimeException('private token storage detail');
        }
        unset($this->records[$tokenDigest]);
    }

    private function revokePendingForAccount(AuthenticatedIdentity $identity): void
    {
        foreach ($this->records as $digest => $record) {
            if ($record['identity']->subject === $identity->subject
                && $record['identity']->identifier === $identity->identifier
                && $record['identity']->context === $identity->context
            ) {
                unset($this->records[$digest]);
            }
        }
    }
}

final class TestDelivery implements PasswordRecoveryDeliveryInterface
{
    /** @var list<array{user: AuthenticatableInterface, token: string, expiresAt: int}> */
    public array $deliveries = [];

    public bool $fail = false;

    public string $lastAttemptedToken = '';

    public function enqueue(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $token,
        int $expiresAt,
    ): void
    {
        $this->lastAttemptedToken = $token;
        if ($this->fail) {
            throw new \RuntimeException('private delivery detail');
        }
        $this->deliveries[] = ['user' => $user, 'token' => $token, 'expiresAt' => $expiresAt];
    }
}

final class AlwaysRehashVerifier implements CredentialVerifierInterface
{
    public function __construct(private readonly \GouveaTech\Security\Password\PasswordHasher $hasher)
    {
    }

    public function isValidPassword(#[\SensitiveParameter] string $password): bool
    {
        return $password !== '' && strlen($password) <= 72 && !str_contains($password, "\0");
    }

    public function hash(#[\SensitiveParameter] string $password): string
    {
        return $this->hasher->hash($password);
    }

    public function verify(#[\SensitiveParameter] string $password, #[\SensitiveParameter] string $passwordHash): bool
    {
        return $this->hasher->verify($password, $passwordHash);
    }

    public function needsRehash(#[\SensitiveParameter] string $passwordHash): bool
    {
        return true;
    }

    public function verifyUnknown(#[\SensitiveParameter] string $password): bool
    {
        return false;
    }
}

final class TestIncidentReporter implements AuthenticationIncidentReporterInterface
{
    /** @var list<array{operation: string, failure: Throwable}> */
    public array $reported = [];

    public bool $fail = false;

    public function report(string $operation, #[\SensitiveParameter] Throwable $failure): void
    {
        if ($this->fail) {
            throw new \RuntimeException('private diagnostics detail');
        }
        $this->reported[] = ['operation' => $operation, 'failure' => $failure];
    }
}

final class FixedAuthenticationContextResolver implements AuthenticationContextResolverInterface
{
    public function __construct(public string $context = 'default')
    {
    }

    public function resolveContext(ServerRequestInterface $request): string
    {
        return $this->context;
    }
}
