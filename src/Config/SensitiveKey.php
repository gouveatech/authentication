<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Config;

use LogicException;
use RuntimeException;

/** Keeps a key in a non-string PHP resource so ordinary object dumps do not reveal its bytes. */
final class SensitiveKey
{
    /** @var resource */
    private mixed $stream;

    public function __construct(#[\SensitiveParameter] string $key)
    {
        $stream = fopen('php://memory', 'w+b');
        if (!is_resource($stream)) {
            throw new RuntimeException('Unable to initialize protected authentication key storage.');
        }

        if (fwrite($stream, $key) !== strlen($key) || !rewind($stream)) {
            fclose($stream);
            throw new RuntimeException('Unable to initialize protected authentication key storage.');
        }

        $this->stream = $stream;
    }

    public function hmac(#[\SensitiveParameter] string $message): string
    {
        if (!is_resource($this->stream) || !rewind($this->stream)) {
            throw new LogicException('The authentication key is unavailable.');
        }

        $key = stream_get_contents($this->stream);
        if (!is_string($key) || !rewind($this->stream)) {
            throw new LogicException('The authentication key is unavailable.');
        }

        return hash_hmac('sha256', $message, $key);
    }

    /** @return array{key: string} */
    public function __debugInfo(): array
    {
        return ['key' => '[redacted]'];
    }

    /** @return never */
    public function __serialize(): array
    {
        throw new LogicException('Authentication keys cannot be serialized.');
    }

    /** @param array<array-key, mixed> $data @return never */
    public function __unserialize(array $data): void
    {
        throw new LogicException('Authentication keys cannot be unserialized.');
    }

    /** @return never */
    public function __clone(): void
    {
        throw new LogicException('Authentication keys cannot be cloned.');
    }

    /** @param array<array-key, mixed> $properties @return never */
    public static function __set_state(array $properties): self
    {
        throw new LogicException('Authentication keys cannot be restored from exported state.');
    }

    public function __destruct()
    {
        if (is_resource($this->stream)) {
            fclose($this->stream);
        }
    }
}
