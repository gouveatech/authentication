<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Integration;

use FilesystemIterator;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

final class InstalledDemoTest extends TestCase
{
    public function testHttpDemoFindsTheConsumerAutoloaderWhenInstalled(): void
    {
        $root = dirname(__DIR__, 2);
        $temporaryRoot = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'gouveatech-auth-installed-' . bin2hex(random_bytes(6));
        $installedExample = $temporaryRoot . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'gouveatech'
            . DIRECTORY_SEPARATOR . 'authentication' . DIRECTORY_SEPARATOR . 'examples' . DIRECTORY_SEPARATOR . 'http'
            . DIRECTORY_SEPARATOR . 'demo.php';
        $consumerAutoload = $temporaryRoot . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';

        if (!mkdir(dirname($installedExample), 0700, true)) {
            throw new RuntimeException('Could not create the installed-package fixture.');
        }

        try {
            self::assertTrue(copy($root . DIRECTORY_SEPARATOR . 'examples' . DIRECTORY_SEPARATOR . 'http' . DIRECTORY_SEPARATOR . 'demo.php', $installedExample));
            self::assertTrue(file_put_contents(
                $consumerAutoload,
                '<?php require ' . var_export($root . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php', true) . ';' . PHP_EOL,
            ) !== false);

            $process = proc_open(
                [PHP_BINARY, $installedExample],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                $temporaryRoot,
            );
            if (!is_resource($process)) {
                throw new RuntimeException('Could not start the installed Authentication demo.');
            }

            fclose($pipes[0]);
            $stdout = (string) stream_get_contents($pipes[1]);
            $stderr = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exitCode = proc_close($process);

            self::assertSame(0, $exitCode, $stdout . $stderr);
            self::assertStringContainsString('Core + HTTP + Session + Security authentication demo passed.', $stdout);
        } finally {
            $this->removeTree($temporaryRoot);
        }
    }

    private function removeTree(string $path): void
    {
        if (!is_dir($path)) {
            return;
        }

        $entries = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($entries as $entry) {
            if (!$entry instanceof SplFileInfo) {
                continue;
            }
            if ($entry->isDir() && !$entry->isLink()) {
                rmdir($entry->getPathname());
            } else {
                unlink($entry->getPathname());
            }
        }
        rmdir($path);
    }
}
