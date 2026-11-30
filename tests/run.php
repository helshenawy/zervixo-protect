<?php

declare(strict_types=1);

/*
 * Self-test: each case must print the same thing before and after protection,
 * with and without string encoding, and no comment may survive.
 */

require __DIR__.'/../autoload.php';

use Zervixo\Protect\Protector;

$cases = [
    'locals and loops' => <<<'PHP'
        // SECRET comment
        function total(array $items) { $sum = 0; foreach ($items as $key => $value) { $sum += $value; } return $sum; }
        echo total([1, 2, 3]);
        PHP,
    'parameters keep their names (named arguments)' => <<<'PHP'
        function greet(string $name, string $mark = '!') { $text = "hi {$name}$mark"; return $text; }
        echo greet(mark: '?', name: 'sam');
        PHP,
    'closures with use, arrow functions' => <<<'PHP'
        function run() { $base = 10; $factor = 3; $a = function ($x) use ($base) { $local = $x + $base; return $local; };
            $b = fn ($y) => $y * $factor; return $a(1).'-'.$b(2); }
        echo run();
        PHP,
    'compact and extract are left alone' => <<<'PHP'
        function pack_() { $first = 1; $second = 2; return compact('first', 'second'); }
        function open_() { extract(['answer' => 42]); return $answer; }
        echo json_encode(pack_()), open_();
        PHP,
    'variable variables' => <<<'PHP'
        function vv() { $target = 'dyn'; $$target = 7; return $dyn; }
        echo vv();
        PHP,
    'static, catch, references, by-ref closure' => <<<'PHP'
        function counter() { static $count = 0; return ++$count; }
        function fail_() { try { throw new RuntimeException('boom'); } catch (RuntimeException $error) { return $error->getMessage(); } }
        function ref() { $list = [3, 1, 2]; sort($list); $total = 0; $add = function ($n) use (&$total) { $total += $n; }; array_map($add, $list); return implode(',', $list).':'.$total; }
        echo counter(), counter(), fail_(), ref();
        PHP,
    'classes, attributes, heredoc, constants' => <<<'PHP'
        /** SECRET doc block */
        #[Attribute] class Tag { public function __construct(public string $label = 'x') {} }
        #[Tag(label: 'kept')] class Box { const KIND = 'box'; private array $items = [];
            public function add(string $item): static { $copy = $item; $this->items[] = $copy; return $this; }
            public function show(): string { $kind = self::KIND; return <<<TXT
        {$kind}: {$this->items[0]}
        TXT; } }
        echo (new Box)->add('é-عربي')->show(), (new ReflectionClass(Box::class))->getAttributes()[0]->newInstance()->label;
        PHP,
    'enum, match, nullsafe, namespaces, generators, readonly, hooks' => <<<'PHP'
        enum Color: string { case Red = 'r'; public function label(): string { $word = match ($this) { self::Red => 'red' }; return $word; } }
        final readonly class Point { public function __construct(public int $x = 1) {} }
        class Hooked { public string $name = '' { set(string $value) { $trimmed = trim($value); $this->name = $trimmed; } } }
        function gen() { $items = ['a' => 1, 'b' => 2]; foreach ($items as $k => $v) { yield $k => $v; } }
        function misc() { $object = null; $missing = $object?->x ?? 'none'; [$first, , $third] = [1, 2, 3]; ['k' => $picked] = ['k' => 'v'];
            $outer = 1; $deep = function () use ($outer) { $inner = fn () => $outer + 1; return function () use ($inner) { return $inner(); }; };
            $h = new Hooked; $h->name = '  ok  '; $p = new Point(x: 5);
            return $missing.$first.$third.$picked.$deep()().Color::from('r')->label().$h->name.$p->x; }
        foreach (gen() as $key => $value) { echo $key.$value; }
        echo misc(), __NAMESPACE__;
        PHP,
];

$folder = sys_get_temp_dir().'/zervixo-protect-test-'.bin2hex(random_bytes(4));
mkdir($folder);
$failed = 0;

foreach ([false, true] as $strings) {
    $protector = new Protector($strings);

    foreach ($cases as $name => $body) {
        $code = "<?php\ndeclare(strict_types=1);\n".$body;
        file_put_contents("{$folder}/a.php", $code);
        $protected = $protector->protect($code);
        file_put_contents("{$folder}/b.php", $protected);

        $before = shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg("{$folder}/a.php").' 2>&1');
        $after = shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg("{$folder}/b.php").' 2>&1');
        $ok = $before === $after && ! str_contains($protected, 'SECRET');

        if (! $ok) {
            $failed++;
            echo "FAIL ({$name}, strings=".(int) $strings.")\n before: {$before}\n after:  {$after}\n{$protected}\n";
        }
    }
}

// It must actually rename something.
$sample = (new Protector)->protect('<?php function f() { $customerSecretTotal = 1; return $customerSecretTotal; }');

if (str_contains($sample, 'customerSecretTotal')) {
    $failed++;
    echo "FAIL: a local variable kept its name\n";
}

array_map('unlink', glob("{$folder}/*.php"));
rmdir($folder);

echo $failed === 0 ? 'OK: '.(count($cases) * 2 + 1)." checks passed\n" : "{$failed} failed\n";
exit($failed === 0 ? 0 : 1);
