<?php

declare(strict_types=1);

spl_autoload_register(function (string $class): void {
    foreach (['PhpParser\\' => __DIR__.'/lib/php-parser/lib/PhpParser/', 'Zervixo\\Protect\\' => __DIR__.'/src/'] as $prefix => $folder) {
        if (str_starts_with($class, $prefix)) {
            $file = $folder.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';

            if (is_file($file)) {
                require $file;
            }
        }
    }
});

// Three small classes share one file.
require __DIR__.'/src/Protector.php';
