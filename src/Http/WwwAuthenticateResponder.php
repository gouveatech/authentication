<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Http;

use GouveaTech\Authentication\Contract\AuthenticationFailureResponderInterface;
use InvalidArgumentException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

/**
 * Sends a 401 challenge for an HTTP authentication scheme configured by the host application.
 * This package does not parse Authorization request credentials.
 */
final class WwwAuthenticateResponder implements AuthenticationFailureResponderInterface
{
    private readonly string $challenge;

    /** @param array<array-key, mixed> $parameters RFC auth-param names and string values */
    public function __construct(
        private readonly ResponseFactoryInterface $responses,
        private readonly StreamFactoryInterface $streams,
        string $scheme,
        array $parameters = [],
    ) {
        if (!self::isToken($scheme)) {
            throw new InvalidArgumentException('The HTTP authentication scheme is invalid.');
        }

        $challenge = $scheme;
        $seen = [];
        foreach ($parameters as $name => $value) {
            if (!is_string($name)
                || !self::isToken($name)
                || !is_string($value)
                || strlen($value) > 1024
                || preg_match('/[\x00-\x1f\x7f]/', $value) === 1
                || isset($seen[strtolower($name)])
            ) {
                throw new InvalidArgumentException('The HTTP authentication challenge parameters are invalid.');
            }

            $seen[strtolower($name)] = true;
            $quotedValue = str_replace(['\\', '"'], ['\\\\', '\\"'], $value);
            $challenge .= ' ' . $name . '="' . $quotedValue . '"';
        }

        if (strtolower($scheme) === 'basic' && !isset($seen['realm'])) {
            throw new InvalidArgumentException('The Basic authentication challenge requires a realm.');
        }

        if (strlen($challenge) > 8192) {
            throw new InvalidArgumentException('The HTTP authentication challenge is too long.');
        }

        $this->challenge = $challenge;
    }

    public function respond(ServerRequestInterface $request): ResponseInterface
    {
        return $this->responses->createResponse(401)
            ->withHeader('WWW-Authenticate', $this->challenge)
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Content-Type', 'text/plain; charset=utf-8')
            ->withBody($this->streams->createStream('Unauthenticated.'));
    }

    private static function isToken(string $value): bool
    {
        return $value !== ''
            && preg_match('/\A[!#$%&\'*+.^_`|~0-9A-Za-z-]+\z/D', $value) === 1;
    }
}
