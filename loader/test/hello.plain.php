<?php

declare(strict_types=1);

function greet(string $name): string
{
    $message = "Hello, {$name}! This file was decrypted in memory and compiled by zx_loader.";

    return $message;
}

echo greet('Zervixo'), PHP_EOL;
echo 2 + 2, PHP_EOL;
