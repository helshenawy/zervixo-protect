<?php

declare(strict_types=1);

/*
 * Usage:
 *   php protect.php <folder>                       protect in place
 *   php protect.php <source> <new-output-folder>   protect a copy
 * Options:
 *   --strings          also write string literals as byte escapes
 *   --only=a,b         limit to these sub-folders (for a project root)
 *   --report=<file>    write what was done, as JSON
 *
 * Templates (*.blade.php) and vendor/, node_modules/ are left as they are.
 */

require __DIR__.'/autoload.php';

use Zervixo\Protect\Protector;

ini_set('memory_limit', '1024M');

const VERSION = '0.1.0';

if (in_array('--version', $argv, true)) {
    echo 'zx-protect '.VERSION."\n";
    exit(0);
}

if (count($argv) < 2 || in_array('--help', $argv, true)) {
    echo "zx-protect ".VERSION." - PHP source obfuscator (not encryption)\n"
        ."  php protect.php <folder>                 protect in place\n"
        ."  php protect.php <source> <new-output>    protect a copy\n"
        ."  --only=app,src   --strings   --report=file.json   --version   --help\n";
    exit(count($argv) < 2 ? 2 : 0);
}

$options = [];
$paths = [];

foreach (array_slice($argv, 1) as $argument) {
    if (str_starts_with($argument, '--')) {
        [$name, $value] = array_pad(explode('=', substr($argument, 2), 2), 2, true);
        $options[$name] = $value;
    } else {
        $paths[] = rtrim($argument, '/\\');
    }
}

if ($paths === [] || ! is_dir($paths[0])) {
    fwrite(STDERR, "Give an existing folder.\n");
    exit(2);
}

$source = realpath($paths[0]);
$output = $paths[1] ?? null;

if ($output !== null && file_exists($output)) {
    fwrite(STDERR, "The output folder already exists.\n");
    exit(2);
}

// Never rewrite a working copy under version control by mistake.
if ($output === null && is_dir($source.'/.git')) {
    fwrite(STDERR, "Refusing to protect a git working copy in place.\n");
    exit(2);
}

$only = isset($options['only']) ? array_filter(explode(',', (string) $options['only'])) : [''];
$protector = new Protector(isset($options['strings']));
$report = ['protected' => 0, 'copied' => 0, 'failed' => []];

$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($source, FilesystemIterator::SKIP_DOTS));

foreach ($files as $file) {
    $path = $file->getPathname();
    $relative = str_replace('\\', '/', substr($path, strlen($source) + 1));
    $wanted = array_filter($only, fn (string $folder): bool => $folder === '' || str_starts_with($relative, $folder.'/')) !== [];
    $isCode = $wanted
        && str_ends_with($relative, '.php')
        && ! str_ends_with($relative, '.blade.php')
        && ! preg_match('~(^|/)(vendor|node_modules|\.git|storage)/~', $relative);

    $target = ($output ?? $source).'/'.$relative;

    if ($output !== null && ! is_dir(dirname($target))) {
        mkdir(dirname($target), 0777, true);
    }

    if (! $isCode) {
        if ($output !== null) {
            copy($path, $target);
            $report['copied']++;
        }

        continue;
    }

    try {
        file_put_contents($target, $protector->protect((string) file_get_contents($path)));
        $report['protected']++;
    } catch (Throwable $e) {
        $report['failed'][$relative] = $e->getMessage();
    }
}

if (isset($options['report'])) {
    file_put_contents((string) $options['report'], json_encode($report, JSON_PRETTY_PRINT));
}

echo "protected: {$report['protected']}, copied: {$report['copied']}, failed: ".count($report['failed'])."\n";

foreach (array_slice($report['failed'], 0, 10, true) as $name => $reason) {
    fwrite(STDERR, "  {$name}: {$reason}\n");
}

// A build must stop rather than ship files it believes are protected.
exit($report['failed'] === [] && $report['protected'] > 0 ? 0 : 1);
