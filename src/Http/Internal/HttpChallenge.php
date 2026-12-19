<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Http\Internal;

/**
 * Strict RFC 9110 section 11.1 syntax check for one WWW-Authenticate field value (a comma-separated list of
 * challenges), plus the RFC 7617 rule that every Basic challenge carries exactly one realm. It validates syntax
 * only; it never evaluates credentials.
 *
 * @internal
 */
final class HttpChallenge
{
    public static function isValid(string $value): bool
    {
        $length = strlen($value);
        if ($value === '' || $length > 8192) {
            return false;
        }

        $position = 0;
        while (true) {
            $scheme = self::token($value, $position);
            if ($scheme === '') {
                return false;
            }

            $parameters = [];
            $token68 = false;
            if ($position < $length && ($value[$position] === ' ' || $value[$position] === "\t")) {
                self::skipSpaces($value, $position);
                if ($position >= $length) {
                    return false;
                }
                if (self::token68($value, $position)) {
                    $token68 = true;
                } elseif (!self::parameters($value, $position, $parameters)) {
                    return false;
                }
            }

            if (strtolower($scheme) === 'basic' && ($token68 || !isset($parameters['realm']))) {
                return false;
            }

            self::skipSpaces($value, $position);
            if ($position >= $length) {
                return true;
            }
            if ($value[$position] !== ',') {
                return false;
            }
            $position++;
            self::skipSpaces($value, $position);
            if ($position >= $length) {
                return false;
            }
        }
    }

    /**
     * Reads `auth-param *( OWS "," OWS auth-param )` and stops before the next challenge.
     *
     * @param array<string, true> $parameters
     */
    private static function parameters(string $value, int &$position, array &$parameters): bool
    {
        while (true) {
            $name = self::token($value, $position);
            if ($name === '') {
                return false;
            }
            self::skipSpaces($value, $position);
            if (($value[$position] ?? '') !== '=') {
                return false;
            }
            $position++;
            self::skipSpaces($value, $position);
            if (!self::parameterValue($value, $position)) {
                return false;
            }
            $key = strtolower($name);
            if (isset($parameters[$key])) {
                return false;
            }
            $parameters[$key] = true;

            $afterValue = $position;
            self::skipSpaces($value, $position);
            if (($value[$position] ?? '') !== ',') {
                $position = $afterValue;

                return true;
            }
            $comma = $position;
            $position++;
            self::skipSpaces($value, $position);

            // The next element is another parameter only when it is `token BWS "="`; otherwise it starts a challenge.
            $probe = $position;
            if (self::token($value, $probe) === '') {
                return false;
            }
            self::skipSpaces($value, $probe);
            if (($value[$probe] ?? '') !== '=') {
                $position = $comma;

                return true;
            }
        }
    }

    private static function parameterValue(string $value, int &$position): bool
    {
        if (($value[$position] ?? '') === '"') {
            $position++;
            $length = strlen($value);
            while ($position < $length) {
                $character = $value[$position];
                $code = ord($character);
                if ($character === '"') {
                    $position++;

                    return true;
                }
                if ($character === '\\') {
                    $next = $value[$position + 1] ?? '';
                    $nextCode = $next === '' ? -1 : ord($next);
                    if ($next === '' || ($nextCode < 0x20 && $next !== "\t") || $nextCode === 0x7f) {
                        return false;
                    }
                    $position += 2;
                    continue;
                }
                if (($code < 0x20 && $character !== "\t") || $code === 0x7f) {
                    return false;
                }
                $position++;
            }

            return false;
        }

        return self::token($value, $position) !== '';
    }

    /** token68 = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=", only when followed by a list boundary. */
    private static function token68(string $value, int &$position): bool
    {
        if (preg_match('/\G[A-Za-z0-9._+\/~-]+=*(?=[ \t]*(?:,|\z))/D', $value, $match, 0, $position) !== 1) {
            return false;
        }
        $position += strlen($match[0]);

        return true;
    }

    private static function token(string $value, int &$position): string
    {
        if (preg_match('/\G[!#$%&\'*+.^_`|~0-9A-Za-z-]+/D', $value, $match, 0, $position) !== 1) {
            return '';
        }
        $position += strlen($match[0]);

        return $match[0];
    }

    private static function skipSpaces(string $value, int &$position): void
    {
        $length = strlen($value);
        while ($position < $length && ($value[$position] === ' ' || $value[$position] === "\t")) {
            $position++;
        }
    }
}
