<?php

declare(strict_types=1);

namespace Zervixo\Protect;

use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\Parser;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;

/**
 * Makes PHP source hard to read while keeping its behaviour. This is
 * OBFUSCATION, not encryption: the result is still PHP that a determined
 * programmer can study.
 *
 * What it does:
 *   - removes every comment and doc block;
 *   - renames variables that live only inside one function;
 *   - optionally writes string literals as byte escapes (same string).
 *
 * What it never renames, because frameworks find them by name: classes,
 * methods, properties, constants, parameters (named arguments and dependency
 * injection), and anything in a function that reaches variables by name
 * (compact, extract, get_defined_vars, $$name, eval, include).
 *
 * Line structure is kept: closure serialisation reads source by line number.
 */
final class Protector
{
    private Parser $parser;

    public function __construct(private readonly bool $encodeStrings = false)
    {
        $this->parser = (new ParserFactory)->createForNewestSupportedVersion();
    }

    public function protect(string $code): string
    {
        $statements = $this->parser->parse($code) ?? [];

        $traverser = new NodeTraverser;
        $traverser->addVisitor(new StripComments);
        $statements = $traverser->traverse($statements);

        $this->renameLocals($statements);

        if ($this->encodeStrings) {
            $traverser = new NodeTraverser;
            $traverser->addVisitor(new EncodeStrings);
            $statements = $traverser->traverse($statements);
        }

        $printed = (new Standard(['newline' => "\n"]))->prettyPrintFile($statements);

        // Throws on anything the engine could not read: never write bad code.
        token_get_all($printed, TOKEN_PARSE);

        return $printed."\n";
    }

    /** @param  array<Node>  $nodes */
    private function renameLocals(array $nodes): void
    {
        foreach ($this->outermostFunctions($nodes) as $function) {
            (new Scope($function))->rename();
        }
    }

    /**
     * @param  array<mixed>  $nodes
     * @return iterable<Node\FunctionLike> functions not inside another function
     */
    private function outermostFunctions(array $nodes): iterable
    {
        foreach ($nodes as $node) {
            if ($node instanceof Node\FunctionLike) {
                yield $node;

                continue;
            }

            if ($node instanceof Node) {
                foreach ($node->getSubNodeNames() as $name) {
                    $child = $node->{$name};
                    yield from $this->outermostFunctions(is_array($child) ? $child : [$child]);
                }
            }
        }
    }
}

final class StripComments extends NodeVisitorAbstract
{
    public function enterNode(Node $node)
    {
        $node->setAttribute('comments', []);

        // A statement holding only a comment.
        return null;
    }

    public function leaveNode(Node $node)
    {
        return $node instanceof Node\Stmt\Nop ? NodeTraverser::REMOVE_NODE : null;
    }
}

final class EncodeStrings extends NodeVisitorAbstract
{
    /** Strings the engine needs as written, or that are huge. */
    private const LIMIT = 200;

    public function enterNode(Node $node)
    {
        if ($node instanceof Node\Scalar\String_ && $node->value !== '' && strlen($node->value) <= self::LIMIT) {
            $escaped = '';

            foreach (str_split($node->value) as $byte) {
                $escaped .= sprintf('\x%02x', ord($byte));
            }

            $node->setAttribute('kind', Node\Scalar\String_::KIND_DOUBLE_QUOTED);
            $node->setAttribute('rawValue', '"'.$escaped.'"');
            // The printer re-escapes values; an inline constant keeps ours.
            return new Node\Expr\ConstFetch(new Node\Name('"'.$escaped.'"'), $node->getAttributes());
        }

        return null;
    }
}
