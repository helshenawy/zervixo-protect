<?php

declare(strict_types=1);

namespace Zervixo\Protect;

use PhpParser\Node;
use PhpParser\Node\Expr;

/**
 * One function together with the closures and arrow functions inside it: they
 * can share variables, so their names are decided together.
 */
final class Scope
{
    /** Calls that read or create variables by their name. */
    private const BY_NAME = ['compact', 'extract', 'get_defined_vars'];

    private const NEVER = ['this', 'GLOBALS', '_GET', '_POST', '_COOKIE', '_FILES', '_SERVER', '_ENV', '_REQUEST', '_SESSION', 'http_response_header', 'argv', 'argc', 'php_errormsg'];

    /** @var array<string, true> names that must stay as written, anywhere in the tree */
    private array $fixed = [];

    /** @var array<string, true> */
    private array $seen = [];

    /** @var array<string, string> */
    private array $map = [];

    private bool $untouchable = false;

    public function __construct(private readonly Node\FunctionLike $function) {}

    public function rename(): void
    {
        $this->survey($this->function);

        if ($this->untouchable) {
            return;
        }

        $number = 0;

        foreach (array_keys($this->seen) as $name) {
            if (isset($this->fixed[$name]) || in_array($name, self::NEVER, true)) {
                continue;
            }

            do {
                $new = '_'.base_convert((string) (++$number * 7919 + 1296), 10, 36);
            } while (isset($this->seen[$new]) || isset($this->fixed[$new]));

            $this->map[$name] = $new;
        }

        $this->apply($this->function);
    }

    /** Collects names, and what forbids renaming. */
    private function survey(Node $node): void
    {
        // A class declared inside a function has scopes of its own; leave all alone.
        if ($node instanceof Node\Stmt\ClassLike || $node instanceof Expr\Eval_ || $node instanceof Expr\Include_) {
            $this->untouchable = true;

            return;
        }

        if ($node instanceof Expr\FuncCall) {
            if (! $node->name instanceof Node\Name) {
                // A call through a variable could be compact() by name.
                if ($node->name instanceof Node\Scalar\String_) {
                    $this->untouchable = true;
                }
            } elseif (in_array(strtolower($node->name->getLast()), self::BY_NAME, true)) {
                $this->untouchable = true;
            }
        }

        if ($node instanceof Node\Param && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
            $this->fixed[$node->var->name] = true;
        }

        if ($node instanceof Node\Stmt\Global_ || $node instanceof Node\Stmt\Static_) {
            foreach ($node->vars as $var) {
                $inner = $var instanceof Node\StaticVar ? $var->var : $var;

                if ($inner instanceof Expr\Variable && is_string($inner->name)) {
                    $this->fixed[$inner->name] = true;
                }
            }
        }

        if ($node instanceof Expr\Variable) {
            if (! is_string($node->name)) {
                $this->untouchable = true;
            } else {
                $this->seen[$node->name] = true;
            }
        }

        foreach ($this->children($node) as $child) {
            $this->survey($child);
        }
    }

    private function apply(Node $node): void
    {
        if ($node instanceof Expr\Variable && is_string($node->name) && isset($this->map[$node->name])) {
            $node->name = $this->map[$node->name];
        }

        foreach ($this->children($node) as $child) {
            $this->apply($child);
        }
    }

    /** @return iterable<Node> */
    private function children(Node $node): iterable
    {
        foreach ($node->getSubNodeNames() as $name) {
            foreach (is_array($node->{$name}) ? $node->{$name} : [$node->{$name}] as $child) {
                if ($child instanceof Node) {
                    yield $child;
                }
            }
        }
    }
}
