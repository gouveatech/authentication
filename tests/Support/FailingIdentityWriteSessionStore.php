<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Support;

use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionStoreInterface;
use RuntimeException;

/** Session store that fails before persisting the authentication identity. */
final class FailingIdentityWriteSessionStore implements SessionStoreInterface
{
    /** @var array<string, mixed> */
    private array $attributes = [];

    private bool $active = false;

    private ?string $sessionId = null;

    private bool $identityWriteAttempted = false;

    private bool $identityPersisted = false;

    private bool $destroyed = false;

    public function __construct(private readonly bool $failIdentityWrite = true)
    {
    }

    public function start(SessionConfiguration $configuration, ?string $requestedSessionId = null): void
    {
        if ($this->active) {
            throw new RuntimeException('The test session is already active.');
        }

        $this->sessionId = $requestedSessionId ?? str_repeat('a', 32);
        $this->attributes = [];
        $this->active = true;
    }

    public function isActive(): bool
    {
        return $this->active;
    }

    public function id(): string
    {
        $this->assertActive();

        return $this->sessionId ?? throw new RuntimeException('The test session ID is missing.');
    }

    public function has(string $key): bool
    {
        $this->assertActive();

        return array_key_exists($key, $this->attributes);
    }

    public function get(string $key): mixed
    {
        $this->assertActive();

        return $this->attributes[$key] ?? null;
    }

    public function set(string $key, mixed $value): void
    {
        $this->assertActive();
        if ($key === AuthenticatedIdentity::REQUEST_ATTRIBUTE) {
            $this->identityWriteAttempted = true;
            if ($this->failIdentityWrite) {
                throw new RuntimeException('Injected identity persistence failure.');
            }
        }

        $this->attributes[$key] = $value;
        if ($key === AuthenticatedIdentity::REQUEST_ATTRIBUTE) {
            $this->identityPersisted = true;
        }
    }

    public function remove(string $key): void
    {
        $this->assertActive();
        unset($this->attributes[$key]);
    }

    public function clear(): void
    {
        $this->assertActive();
        $this->attributes = [];
    }

    public function regenerate(): void
    {
        $this->assertActive();
        $this->sessionId = str_repeat('b', 32);
    }

    public function destroy(): void
    {
        $this->assertActive();
        $this->attributes = [];
        $this->active = false;
        $this->sessionId = null;
        $this->destroyed = true;
    }

    public function abort(): void
    {
        $this->attributes = [];
        $this->active = false;
        $this->sessionId = null;
    }

    public function close(): void
    {
        $this->active = false;
        $this->sessionId = null;
    }

    public function identityWriteAttempted(): bool
    {
        return $this->identityWriteAttempted;
    }

    public function identityWasPersisted(): bool
    {
        return $this->identityPersisted;
    }

    public function wasDestroyed(): bool
    {
        return $this->destroyed;
    }

    private function assertActive(): void
    {
        if (!$this->active || $this->sessionId === null) {
            throw new RuntimeException('An active test session is required.');
        }
    }
}
