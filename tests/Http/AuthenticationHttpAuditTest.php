<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Http;

use GouveaTech\Authentication\Contract\AuthenticationFailureResponderInterface;
use GouveaTech\Authentication\Http\AuthenticationMiddleware;
use GouveaTech\Authentication\Http\SessionLoginRedirectResponder;
use GouveaTech\Authentication\Http\WwwAuthenticateResponder;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Tests\Support\FixedAuthenticationContextResolver;
use GouveaTech\Authentication\Tests\Support\TestSession;
use GouveaTech\Core\Container\Container;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionManagerInterface;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RuntimeException;

/** Independent audit (GT-FRAMEWORK-006-AUTH-HTTP-REAUDIT-001) of the HTTP failure responses. */
final class AuthenticationHttpAuditTest extends TestCase
{
    /** @param list<string> $challenges */
    #[DataProvider('validChallenges')]
    public function testWellFormedChallengesFromACustomResponderAreForwarded(array $challenges): void
    {
        $response = $this->runWith(static fn (Psr17Factory $f): ResponseInterface => self::challenge401($f, $challenges));

        self::assertSame(401, $response->getStatusCode());
        self::assertSame($challenges, $response->getHeader('WWW-Authenticate'));
        self::assertSame('Unauthenticated.', (string) $response->getBody());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    /** @return iterable<string, array{list<string>}> */
    public static function validChallenges(): iterable
    {
        yield 'basic with realm' => [['Basic realm="api"']];
        yield 'basic realm and charset' => [['Basic realm="api", charset="UTF-8"']];
        yield 'basic charset before realm' => [['Basic charset="UTF-8", realm="api"']];
        yield 'basic with accented realm (obs-text)' => [["Basic realm=\"\xC3\x81rea privada\""]];
        yield 'bearer without parameters' => [['Bearer']];
        yield 'bearer with error params' => [['Bearer realm="api", error="invalid_token"']];
        yield 'token68' => [['Negotiate YIIB5gYGKwYBBQUCoIIB2jCCAdagJDAiBgkqhkiC9xIBAgIGCSqGSIb3EgECAgYKKwYBBAGCNwICCg==']];
        yield 'two challenges in one value' => [['Bearer realm="a", Basic realm="b"']];
        yield 'two header lines' => [['Bearer realm="a"', 'Basic realm="b"']];
        yield 'quoted pair' => [['Basic realm="say \\"hi\\""']];
    }

    /** @param list<string> $challenges */
    #[DataProvider('malformedChallenges')]
    public function testMalformedOrIncompleteChallengesBecomeGeneric503(array $challenges): void
    {
        $response = $this->runWith(static fn (Psr17Factory $f): ResponseInterface => self::challenge401($f, $challenges));

        self::assertSame(503, $response->getStatusCode());
        self::assertSame([], $response->getHeader('WWW-Authenticate'));
        self::assertSame('Authentication is temporarily unavailable.', (string) $response->getBody());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    /** @return iterable<string, array{list<string>}> */
    public static function malformedChallenges(): iterable
    {
        yield 'basic without realm' => [['Basic']];
        yield 'basic with only charset' => [['Basic charset="UTF-8"']];
        yield 'basic realm in a different challenge' => [['Bearer realm="a", Basic']];
        yield 'basic with token68 instead of realm' => [['Basic dXNlcjpwYXNz']];
        yield 'basic with duplicated realm' => [['Basic realm="a", realm="b"']];
        yield 'unterminated quote' => [['Basic realm="api']];
        yield 'stray closing quote' => [['Bearer realm=api"']];
        yield 'dangling backslash in quotes' => [['Basic realm="api\\']];
        yield 'empty list element only' => [[',']];
        yield 'scheme with illegal characters' => [['Ba(sic realm="a"']];
        yield 'parameter name with space' => [['Bearer my realm="a"']];
        yield 'one good one bad header line' => [['Bearer realm="a"', 'Basic']];
        yield 'leading comma' => [[', Basic realm="a"']];
    }

    public function testResponderFailureNeverLeaksItsMessage(): void
    {
        $response = $this->runWith(static fn (): ResponseInterface => throw new RuntimeException('responder secret sentinel'));

        self::assertSame(503, $response->getStatusCode());
        self::assertStringNotContainsString('sentinel', (string) $response->getBody());
    }

    public function testBuiltInResponderAndMiddlewareAgreeOnEveryRealmItAccepts(): void
    {
        $factory = new Psr17Factory();
        foreach (['api', 'private "area"', "\xC3\x81rea privada", 'a, b', 'back\\slash', str_repeat('x', 1024)] as $realm) {
            $responder = new WwwAuthenticateResponder($factory, $factory, 'Basic', ['realm' => $realm]);
            $response = $this->runWith(null, $responder);

            self::assertSame(401, $response->getStatusCode(), 'Realm accepted by the responder must not become a 503.');
        }
    }

    public function testBuiltInChallengeResponderRefusesBasicWithoutRealmAndDuplicateParameters(): void
    {
        $factory = new Psr17Factory();
        $refused = 0;
        foreach ([['Basic', []], ['basic', ['charset' => 'UTF-8']], ['Bearer', ['realm' => 'a', 'REALM' => 'b']]] as [$scheme, $parameters]) {
            try {
                new WwwAuthenticateResponder($factory, $factory, $scheme, $parameters);
            } catch (InvalidArgumentException) {
                $refused++;
            }
        }

        self::assertSame(3, $refused);
    }

    /** @param array{int, string|null} $shape */
    #[DataProvider('redirectShapes')]
    public function testOnlyLocalRedirectsSurviveAndCarryNoBodyOrForeignHeaders(array $shape, int $expected): void
    {
        [$status, $location] = $shape;
        $response = $this->runWith(static function (Psr17Factory $f) use ($status, $location): ResponseInterface {
            $built = $f->createResponse($status)
                ->withHeader('Set-Cookie', 'PHPSESSID=stolen')
                ->withHeader('X-Debug', 'trace')
                ->withBody($f->createStream('private body'));

            return $location === null ? $built : $built->withHeader('Location', $location);
        });

        self::assertSame($expected, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('', (string) $response->getBody() === 'private body' ? 'leak' : '');
        self::assertSame([], $response->getHeader('Set-Cookie'));
        self::assertSame([], $response->getHeader('X-Debug'));
        if ($expected !== 503) {
            self::assertSame($location, $response->getHeaderLine('Location'));
        } else {
            self::assertSame('', $response->getHeaderLine('Location'));
        }
    }

    /** @return iterable<string, array{array{int, string|null}, int}> */
    public static function redirectShapes(): iterable
    {
        yield '303 local' => [[303, '/login'], 303];
        yield '302 local' => [[302, '/account/sign-in'], 302];
        yield '307 is not a login redirect' => [[307, '/login'], 503];
        yield '308 is not a login redirect' => [[308, '/login'], 503];
        yield '200 from a responder' => [[200, null], 503];
        yield '403 from a responder' => [[403, null], 503];
        yield 'missing Location' => [[303, null], 503];
        yield 'absolute URL' => [[303, 'https://evil.example/login'], 503];
        yield 'scheme-relative URL' => [[303, '//evil.example'], 503];
        yield 'backslash host' => [[303, '/\\evil.example'], 503];
        yield 'encoded slash' => [[303, '/%2Fevil.example'], 503];
        yield 'encoded backslash' => [[303, '/%5cevil.example'], 503];
        yield 'encoded dot segment' => [[303, '/%2e%2e/admin'], 503];
        yield 'plain dot segment' => [[303, '/a/../admin'], 503];
        yield 'encoded CRLF' => [[303, '/login%0d%0aSet-Cookie:x=1'], 503];
        yield 'double slash inside' => [[303, '/a//b'], 503];
        yield 'bad percent' => [[303, '/%zz'], 503];
        yield 'query string' => [[303, '/login?next=//evil.example'], 503];
        yield 'fragment' => [[303, '/login#x'], 503];
        yield 'colon scheme trick' => [[303, 'javascript:alert(1)'], 503];
        yield 'space' => [[303, '/lo gin'], 503];
        yield 'oversized' => [[303, '/' . str_repeat('a', 2048)], 503];
    }

    public function testDefaultConstructionKeepsTheOriginalFiveArgumentContract(): void
    {
        $factory = new Psr17Factory();
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
        );
        $request = $factory->createServerRequest('GET', '/private')
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, new TestSession());

        $response = $middleware->process($request, $this->unreachable());

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('/login', $response->getHeaderLine('Location'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame([], $response->getHeader('WWW-Authenticate'));
        self::assertSame('', (string) $response->getBody());
    }

    public function testRedirectDoesNotReflectTheRequestedUrlOrQuery(): void
    {
        $factory = new Psr17Factory();
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
            new SessionLoginRedirectResponder($factory, '/login'),
        );
        $request = $factory->createServerRequest('POST', 'https://app.example/admin?next=//evil.example&x=%0d%0a')
            ->withHeader('Host', 'evil.example')
            ->withHeader('X-Forwarded-Host', 'evil.example')
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, new TestSession());

        $response = $middleware->process($request, $this->unreachable());

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('/login', $response->getHeaderLine('Location'));
    }

    public function testRespondersThatThrowAnyThrowableOrEmitBrokenResponsesFailClosed(): void
    {
        $factory = new Psr17Factory();
        foreach ([
            static fn (): ResponseInterface => throw new RuntimeException('database password sentinel'),
            static fn (): ResponseInterface => throw new \TypeError('database password sentinel'),
            static fn (): ResponseInterface => throw new \Error('database password sentinel'),
        ] as $behaviour) {
            $response = $this->runWith($behaviour);
            self::assertSame(503, $response->getStatusCode());
            self::assertStringNotContainsString('sentinel', (string) $response->getBody());
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        }
        self::assertInstanceOf(Psr17Factory::class, $factory);
    }

    public function testForgedIdentityAttributeNeverSubstitutesForTheSessionIdentity(): void
    {
        $factory = new Psr17Factory();
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
        );
        $forged = new AuthenticatedIdentity('user', 'mallory', 'default', 'v1');
        $request = $factory->createServerRequest('GET', '/private')
            ->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, $forged)
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, new TestSession());

        $response = $middleware->process($request, $this->unreachable());

        self::assertSame(303, $response->getStatusCode());
    }

    // ------------------------------------------------------------------ helpers

    /** @param list<string> $challenges */
    private static function challenge401(Psr17Factory $factory, array $challenges): ResponseInterface
    {
        $response = $factory->createResponse(401)->withBody($factory->createStream('private body'));
        $first = true;
        foreach ($challenges as $challenge) {
            $response = $first
                ? $response->withHeader('WWW-Authenticate', $challenge)
                : $response->withAddedHeader('WWW-Authenticate', $challenge);
            $first = false;
        }

        return $response;
    }

    /** @param (callable(Psr17Factory): ResponseInterface)|null $build */
    private function runWith(?callable $build, ?AuthenticationFailureResponderInterface $responder = null): ResponseInterface
    {
        $factory = new Psr17Factory();
        $responder ??= new class($factory, $build) implements AuthenticationFailureResponderInterface {
            /** @param (callable(Psr17Factory): ResponseInterface)|null $build */
            public function __construct(private readonly Psr17Factory $factory, private $build)
            {
            }

            public function respond(ServerRequestInterface $request): ResponseInterface
            {
                $build = $this->build;
                if ($build === null) {
                    throw new RuntimeException('No behaviour configured.');
                }

                return $build($this->factory);
            }
        };
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
            $responder,
        );
        $request = $factory->createServerRequest('GET', '/private')
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, new TestSession());

        return $middleware->process($request, $this->unreachable());
    }

    private function unreachable(): RequestHandlerInterface
    {
        return new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                throw new \LogicException('The protected handler must not be reached.');
            }
        };
    }
}
