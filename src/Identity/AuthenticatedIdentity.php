<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Identity;

use GouveaTech\Authentication\Contract\AuthenticatableInterface;
use InvalidArgumentException;

/** Minimal immutable identity safe to place in a request attribute and scalar session payload. */
final class AuthenticatedIdentity
{
    public const REQUEST_ATTRIBUTE = 'gouveatech.authentication.identity';

    public function __construct(
        #[\SensitiveParameter] public readonly string $subject,
        #[\SensitiveParameter] public readonly string $identifier,
        #[\SensitiveParameter] public readonly string $context,
        #[\SensitiveParameter] public readonly string $version,
    ) {
        if (preg_match('/\A[a-z][a-z0-9._-]{0,63}\z/D', $subject) !== 1) {
            throw new InvalidArgumentException('The authentication subject is invalid.');
        }
        self::validateValue($identifier, 'identifier', 255);
        self::validateValue($context, 'context', 255);
        self::validateValue($version, 'version', 128);
    }

    public static function fromUser(#[\SensitiveParameter] AuthenticatableInterface $user): self
    {
        return new self(
            $user->authenticationSubject(),
            $user->authenticationIdentifier(),
            $user->authenticationContext(),
            $user->authenticationVersion(),
        );
    }

    /** @return array{subject: string, identifier: string, context: string, version: string} */
    public function toSessionValue(): array
    {
        return [
            'subject' => $this->subject,
            'identifier' => $this->identifier,
            'context' => $this->context,
            'version' => $this->version,
        ];
    }

    public static function fromSessionValue(#[\SensitiveParameter] mixed $value): ?self
    {
        if (!is_array($value)
            || count($value) !== 4
            || !isset($value['subject'], $value['identifier'], $value['context'], $value['version'])
            || !is_string($value['subject'])
            || !is_string($value['identifier'])
            || !is_string($value['context'])
            || !is_string($value['version'])
        ) {
            return null;
        }

        try {
            return new self($value['subject'], $value['identifier'], $value['context'], $value['version']);
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    public function matches(#[\SensitiveParameter] AuthenticatableInterface $user): bool
    {
        return $this->subject === $user->authenticationSubject()
            && $this->identifier === $user->authenticationIdentifier()
            && $this->context === $user->authenticationContext()
            && $this->version === $user->authenticationVersion();
    }

    private static function validateValue(#[\SensitiveParameter] string $value, string $name, int $maxLength): void
    {
        if ($value === ''
            || strlen($value) > $maxLength
            || preg_match('//u', $value) !== 1
            || preg_match('/[\x00-\x1f\x7f]/', $value) === 1
        ) {
            throw new InvalidArgumentException(sprintf('The authentication %s is invalid.', $name));
        }
    }
}
