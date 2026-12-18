<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Support;

use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticatableInterface;
use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Authentication\Contract\PasswordRecoveryDeliveryInterface;
use GouveaTech\Authentication\Contract\PasswordResetTokenStoreInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Session\Contract\SessionManagerInterface;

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

    public int $rehashUpdates = 0;

    public function add(TestUser $user, ?string $login = null): void
    {
        $this->users[$login ?? $user->id] = $user;
    }

    public function retrieveByCredentials(string $identifier, string $context): ?AuthenticatableInterface
    {
        $this->credentialLookups++;
        if ($this->fail) {
            throw new \RuntimeException('private provider detail');
        }
        $user = $this->users[$identifier] ?? null;
        return $user instanceof TestUser && $user->context === $context ? $user : null;
    }

    public function retrieveByIdentity(AuthenticatedIdentity $identity): ?AuthenticatableInterface
    {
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

    public function updatePasswordHash(AuthenticatableInterface $user, string $passwordHash): void
    {
        if (!$user instanceof TestUser) {
            throw new \RuntimeException('Unknown test user.');
        }
        $this->rehashUpdates++;
        $user->passwordHash = $passwordHash;
    }

    public function replacePassword(AuthenticatableInterface $user, string $passwordHash): void
    {
        if (!$user instanceof TestUser) {
            throw new \RuntimeException('Unknown test user.');
        }
        $user->passwordHash = $passwordHash;
        $user->version = (string) ((int) $user->version + 1);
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

    public function acquire(string $bucket): bool
    {
        if ($this->fail) {
            throw new \RuntimeException('private limiter detail');
        }
        $this->acquired[] = $bucket;
        return $this->allowed;
    }

    public function reset(string $bucket): void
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

    public function issue(AuthenticatedIdentity $identity, string $tokenDigest, int $expiresAt): void
    {
        if ($this->fail) {
            throw new \RuntimeException('private token storage detail');
        }
        $this->records[$tokenDigest] = ['identity' => $identity, 'expiresAt' => $expiresAt];
    }

    public function consume(string $tokenDigest, int $now, string $expectedContext): ?AuthenticatedIdentity
    {
        if ($this->fail) {
            throw new \RuntimeException('private token storage detail');
        }
        $record = $this->records[$tokenDigest] ?? null;
        if ($record === null || $record['expiresAt'] <= $now || $record['identity']->context !== $expectedContext) {
            return null;
        }
        unset($this->records[$tokenDigest]);
        return $record['identity'];
    }

    public function revokeFor(AuthenticatedIdentity $identity): void
    {
        if ($this->fail) {
            throw new \RuntimeException('private token storage detail');
        }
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

    public function enqueue(AuthenticatableInterface $user, string $token, int $expiresAt): void
    {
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

    public function hash(string $password): string
    {
        return $this->hasher->hash($password);
    }

    public function verify(string $password, string $passwordHash): bool
    {
        return $this->hasher->verify($password, $passwordHash);
    }

    public function needsRehash(string $passwordHash): bool
    {
        return true;
    }

    public function verifyUnknown(string $password): bool
    {
        return false;
    }
}
