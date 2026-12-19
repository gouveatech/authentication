<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Http\Internal;

/** Internal validation shared by the built-in and middleware-enforced redirects. */
final class LocalLoginPath
{
    public static function isValid(string $path): bool
    {
        if (strlen($path) > 2048
            || preg_match('~\A/(?!/)[A-Za-z0-9._\~!$&\'()*+,;=:@%/-]*\z~D', $path) !== 1
            || str_contains($path, '//')
            || preg_match('/%(?![A-Fa-f0-9]{2})/', $path) === 1
            || preg_match('/%(?:2f|5c|2e|0[0-9a-f]|1[0-9a-f]|7f)/i', $path) === 1
            || preg_match('~(?:\A|/)\.{1,2}(?:/|\z)~', substr($path, 1)) === 1
        ) {
            return false;
        }

        return true;
    }
}
