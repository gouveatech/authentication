<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Http;

use GouveaTech\Authentication\Http\SessionLoginRedirectResponder;
use GouveaTech\Authentication\Http\WwwAuthenticateResponder;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;

final class AuthenticationFailureResponderTest extends TestCase
{
    public function testSessionRedirectIsConfiguredLocalAndNotCacheable(): void
    {
        $factory = new Psr17Factory();
        $responder = new SessionLoginRedirectResponder($factory, '/account/sign-in');
        $response = $responder->respond($factory->createServerRequest('POST', '/private'));

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('/account/sign-in', $response->getHeaderLine('Location'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame([], $response->getHeader('WWW-Authenticate'));
    }

    public function testSessionRedirectRejectsExternalAndAmbiguousPaths(): void
    {
        $factory = new Psr17Factory();

        $rejectedPaths = 0;
        foreach ([
            'https://attacker.example/login',
            '//attacker.example/login',
            '/\\\\attacker.example/login',
            '/%2f%2fattacker.example/login',
            '/../login',
            "/login\r\nLocation: https://attacker.example",
        ] as $path) {
            try {
                new SessionLoginRedirectResponder($factory, $path);
                self::fail('Unsafe login path was accepted.');
            } catch (InvalidArgumentException) {
                $rejectedPaths++;
            }
        }

        self::assertSame(6, $rejectedPaths);
    }

    public function testChallengeResponderQuotesParametersAndDoesNotCache(): void
    {
        $factory = new Psr17Factory();
        $responder = new WwwAuthenticateResponder($factory, $factory, 'Basic', ['realm' => 'private "area"']);
        $response = $responder->respond($factory->createServerRequest('GET', '/api/private'));

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Basic realm="private \\"area\\""', $response->getHeaderLine('WWW-Authenticate'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('Unauthenticated.', (string) $response->getBody());
    }

    public function testChallengeResponderRejectsInvalidSchemeAndHeaderInjection(): void
    {
        $factory = new Psr17Factory();

        $rejectedConfigurations = 0;
        foreach ([
            static fn () => new WwwAuthenticateResponder($factory, $factory, 'Bad Scheme'),
            static fn () => new WwwAuthenticateResponder($factory, $factory, 'Basic'),
            static fn () => new WwwAuthenticateResponder($factory, $factory, 'Basic', ['realm' => "safe\r\nX-Leak: yes"]),
            static fn () => new WwwAuthenticateResponder($factory, $factory, 'Basic', ['realm' => 'one', 'Realm' => 'two']),
        ] as $create) {
            try {
                $create();
                self::fail('Invalid challenge configuration was accepted.');
            } catch (InvalidArgumentException) {
                $rejectedConfigurations++;
            }
        }

        self::assertSame(4, $rejectedConfigurations);
    }
}
