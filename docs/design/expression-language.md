# Design: a real expression language for `if`

## Why

`Condition` in `ast.rs` today is two hardcoded enum variants:

```rust
pub enum Condition {
    PortOpen(u16),
    OsContains(String),
}
```

That's not a condition language, it's two special cases. The moment someone
wants `if port 22 open and os contains "linux"`, or wants to check a
service's banner, or compare two things, there's no path forward short of
adding another hardcoded variant per idea — which is what's been happening
(`PortOpen`, then `OsContains`, and the next ask is always "and one more
thing"). `set`/`$name` in `vars.rs` has the same shape of problem one level
up: it's a text preprocessor, not a variable system, so a value can never
depend on anything the script discovers at runtime.

This document designs the replacement for `Condition` only — a small,
closed expression grammar that can express boolean combinations and
comparisons over what a host scan actually found. It deliberately does
**not** design a general variable/binding system, functions, or
cross-file imports; those are real, separate features and are called out
as non-goals below so this piece stays shippable on its own.

## Design principles (carried over from the rest of the language)

Omega's existing design already has a consistent answer to "how much
power should this have": as little as the job needs, expressed as a
**closed, enumerable set of operations** rather than an open one —
`SafeAction` in `exploits.rs` is the clearest example ("the ceiling of
harm is a property of the language"), and `Condition`'s two variants are
the same idea applied too narrowly. This design keeps that posture: no
field-name strings, no general function calls, no way to construct a
field access the interpreter can't enumerate and review ahead of time.
Concretely, that means:

- Host fields are a closed Rust enum (`HostField`), not a string the
  parser looks up — an expression can only ever name a field that exists
  in this document and in the code.
- There is exactly one call-shaped form (`host.service(<port>)`), not a
  general function-call grammar.
- Comparison operators are a closed enum (`CmpOp`); there's no operator
  overloading or user-defined comparisons.

## Scope for v1

**In scope:**
- Boolean combinators: `and`, `or`, `not`, with parentheses for grouping.
- Comparisons: `==`, `!=`, `>`, `<`, `>=`, `<=`, `contains`.
- A closed set of host field accessors: `host.ip`, `host.os`,
  `host.hostname`, `host.mac`, `host.vendor`, `host.ports`,
  `host.findings`, and the one call form `host.service(<port>)`.
- String and integer literals.
- `if <expr> { ... } else { ... }` — `else` doesn't exist today and is a
  natural, low-risk addition once `if` takes a real expression.
- The existing `port <n> open` / `os contains "<text>"` surface syntax
  keeps working, unchanged, as sugar that desugars to this same `Expr`
  AST (see "Backward compatibility").

**Out of scope for v1** (explicitly, so this doesn't expand into a
rewrite):
- **Named variables bound to scan results** (e.g. `let x = ...`). This
  needs a real runtime environment (name → value), which is a bigger,
  separate design — `vars.rs`'s compile-time `set`/`$name` substitution
  is untouched by this document. Candidate next step after this one.
- **Functions and imports across `.omega` files.** A module system is
  its own design with its own questions (visibility, what a function is
  allowed to touch, whether it can issue new scans). Not here.
- **Semantic version comparison** (`host.service("ssh").version > "7.2"`
  from the review that prompted this). `>`/`<` in this design work only
  on integers (e.g. port numbers) — comparing version strings
  lexicographically would silently misorder `"10"` before `"9"`, which is
  worse than not having it. A dedicated, well-defined operator for
  dotted-version comparison is a plausible, *bounded* follow-up, but it's
  a separate piece of work with its own test matrix (pre-release tags,
  differing segment counts, etc.) and shouldn't be smuggled in as a side
  effect of generic `>`.
- General list operations (map/filter/length) beyond the one `contains`
  operator.

## Grammar

```
if_stmt    := "if" expr block ("else" block)?

expr       := or_expr
or_expr    := and_expr ("or" and_expr)*
and_expr   := not_expr ("and" not_expr)*
not_expr   := "not" not_expr
            | comparison
comparison := operand (cmp_op operand)?
            | legacy_sugar

cmp_op     := "==" | "!=" | ">" | "<" | ">=" | "<=" | "contains"

operand    := "host" "." field ("(" literal ")")?
            | literal
            | "(" expr ")"

field      := "ip" | "os" | "hostname" | "mac" | "vendor"
            | "ports" | "findings" | "service"

literal    := STRING | NUMBER

legacy_sugar := "port" NUMBER "open"            # => host.ports contains NUMBER
              | "os" "contains" STRING           # => host.os contains STRING (case-insensitive)
```

A bare `comparison` with no `cmp_op` (e.g. a future bare boolean field)
isn't needed in v1 since every current field is a string/list/int, not a
bool — so `comparison` always has an operator in practice today. The
grammar still allows the shorter form so a future boolean field (e.g.
`host.vulnerable`) doesn't need a grammar change, only a new `HostField`
variant and an `Operand::Bool` arm.

### Examples

```omega
if host.os contains "linux" and host.ports contains 22 {
    report
}

if port 22 open and port 80 open {
    report
} else {
    report to "no-web-ssh-combo.json"
}

if host.service(80) == "nginx" {
    report
}

if not (host.mac == "") {
    report
}
```

The last example is a bit awkward (`host.mac` is `Option<String>`, not
`""` when absent — see Value/None below) but is included to show `not`
and parens composing correctly.

## AST

Replaces `Condition` in `ast.rs` entirely — there is no reason to keep
both the old narrow type and a new general one alive at once; the
desugaring happens once, in the parser, so the interpreter only ever
evaluates `Expr`.

```rust
#[derive(Debug, Clone)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Compare(Operand, CmpOp, Operand),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    Contains,
}

#[derive(Debug, Clone)]
pub enum Operand {
    Field(HostField),
    /// The one call-shaped accessor: `host.service(<port>)`.
    ServiceOnPort(u16),
    Lit(Literal),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HostField {
    Ip,
    Os,
    Hostname,
    Mac,
    Vendor,
    Ports,
    Findings,
}

#[derive(Debug, Clone)]
pub enum Literal {
    Int(i64),
    Str(String),
}
```

`Stmt::If` changes from:

```rust
If { condition: Condition, body: Vec<Stmt> }
```

to:

```rust
If { condition: Expr, body: Vec<Stmt>, else_body: Option<Vec<Stmt>> }
```

## Evaluation model

A `Value` enum is introduced in the interpreter (not the AST — it's a
runtime concept, nothing outside evaluation ever constructs one):

```rust
enum Value {
    Int(i64),
    Str(String),
    List(Vec<Value>),
    /// A field that exists on `Host` as `Option<_>` and wasn't set
    /// (e.g. `host.os` before `os_detect` ran). Every comparison
    /// against `None` is `false` except `== ` against another `None`,
    /// which is also `false` — Omega has no "is set" operator in v1,
    /// so the only observable effect of `None` is that comparisons
    /// quietly don't match, which matches today's behavior for
    /// `OsContains` against a host with no detected OS.
    None,
}
```

Evaluation keeps **today's existing host-scoping behavior** unchanged:
`eval_expr` is evaluated against `&self.hosts` (the interpreter's
current host list) with "true if any current host satisfies it"
semantics — exactly what `eval_condition` does today. This isn't a new
decision, it's the existing one, preserved:

- At the top level, `self.hosts` is every discovered host, so `if`
  reads as "if any discovered host matches."
- Inside `for each host { ... }`, `self.hosts` is already narrowed to
  one host per iteration (see `exec_for_each_host`), so `if` inside the
  loop reads as "if *this* host matches" for free, with no special-casing
  needed in `eval_expr` itself.

`host.ports contains 22` means: for the host(s) being evaluated, does
`open_ports` contain `22`. `contains` is overloaded over exactly two
shapes, both closed and known ahead of time:
- `List(Int) contains Int` — port/numeric list membership.
- `Str contains Str` — case-insensitive substring match, matching
  `OsContains`'s existing behavior exactly (see "Backward
  compatibility"). `host.findings contains "text"` is a third shape
  (`findings` is `Vec<String>`): true if *any* finding string contains
  the substring (case-insensitive). Three shapes total, all closed and
  tested.

`==`/`!=` require matching `Value` variants (`Int == Int`, `Str == Str`);
comparing mismatched types, or using `>`/`<`/`>=`/`<=` on anything but
two `Int`s, is a **runtime type error** with a message naming both
operand kinds — not a silent `false`. Silent `false` on a type mistake
(e.g. a typo'd field) is exactly the kind of thing a security engineer
running this against a real engagement should never have to debug by
staring at a report that's missing an expected finding.

## Backward compatibility

Every existing script keeps working without modification. The parser's
legacy sugar branch is tried first and desugars directly into the new
`Expr`, so there are never two code paths in the interpreter:

| Old syntax | Desugars to |
|---|---|
| `if port 22 open { ... }` | `Expr::Compare(Operand::Field(Ports), CmpOp::Contains, Operand::Lit(Int(22)))` |
| `if os contains "linux" { ... }` | `Expr::Compare(Operand::Field(Os), CmpOp::Contains, Operand::Lit(Str("linux")))` |

Both existing parser tests (`parses_verify_and_exploit` doesn't touch
this, but any future `if`-parsing test) should assert on the *desugared*
`Expr` shape, not on a separate `Condition` type, since `Condition` no
longer exists after this lands.

## Error reporting

This repo's lexer already tracks a line number per token (see the
line-diagnostics work landed separately), but `Stmt`/`Expr` nodes
themselves carry no span today — only the parser's token stream does,
and that information is gone by the time the interpreter runs. That's
fine for *parse* errors (they happen while the token stream still has
line numbers) but not for the new *runtime* type errors this design
introduces (`>` on two strings, `==` on an `Int` and a `Str`), which
happen long after parsing finished.

Recommended fix, scoped tightly to this feature: store the line number
on `Stmt::If` itself (`If { condition: Expr, body: Vec<Stmt>, else_body:
Option<Vec<Stmt>>, line: usize }`), captured via the parser's existing
`self.current_line()` at the same point `parse_stmt` already captures
`line` for every other statement. The interpreter then prefixes any
`eval_expr` type error with it. This is the minimum needed for this
feature's own errors to be debuggable; a general "every AST node has a
span" pass is bigger scope and not required here.

## Lexer/parser changes

- **Lexer:** add `(` / `)` as two new token variants (`LParen`,
  `RParen`), mirroring the existing `{`/`}` handling exactly — both as
  dedicated tokens and as word-boundary characters in `read_word` (today
  `(` and `)` would otherwise become part of a bare `Word`, the same way
  `{`/`}` were excluded before this). No other lexer change: comparison
  operators (`==`, `!=`, `>=`, `<=`, `>`, `<`) and `host.field` already
  lex as ordinary `Word` tokens today, since none of `=`, `!`, `<`, `>`,
  `.` are current word-boundary characters. This matches the lexer's own
  stated philosophy (`lexer.rs`'s header comment): keep the lexer tiny,
  let the parser decide what a word means.
- **Parser:** replace `parse_condition` with `parse_expr`, written as
  ordinary recursive-descent precedence climbing (`or_expr` → `and_expr`
  → `not_expr` → `comparison` → `operand`), plus the legacy-sugar branch
  tried before falling into the general grammar. `host.field` is parsed
  by splitting the single `Word` token on `.` and matching the suffix
  against the closed `HostField` list — consistent with "closed
  accessor set," not a generic property-path parser.

## Testing plan

- **Parser:** desugar-equivalence tests (legacy `port N open` and the
  new `host.ports contains N` produce the same `Expr`), precedence
  tests (`a or b and c` groups as `a or (b and c)`), `not` binding
  tighter than `and`/`or`, parenthesized grouping, and error cases
  (unknown field name, `service` called with a non-numeric argument,
  unterminated paren) each asserting the `line N:` prefix from the
  existing line-tracking.
- **Interpreter:** inject hosts with a `#[cfg(test)]`-only constructor
  (or reuse a minimal mocked `ProbeBackend`, which already exists in
  `backend.rs` for exactly this kind of test) covering: each `HostField`
  against a present and an absent (`None`) value, `contains` across all
  three shapes (list-of-int, string, list-of-string), the per-host
  scoping behavior inside `for each host` vs. the "any host" behavior at
  top level, and the new runtime type-error path (`>` on two strings)
  including its line-number prefix.

## Phased implementation order

1. Lexer: `LParen`/`RParen` tokens. Small, isolated, zero behavior
   change for any existing script (parens aren't valid anywhere today).
2. AST: add `Expr`/`CmpOp`/`Operand`/`HostField`/`Literal`; remove
   `Condition`; add `line` and `else_body` to `Stmt::If`.
3. Parser: `parse_expr` + legacy-sugar desugaring, replacing
   `parse_condition`.
4. Interpreter: `Value` enum + `eval_expr`, replacing `eval_condition`;
   wire `else_body` into `exec_if`.
5. Tests from the plan above.
6. README: update the `if` section of the syntax reference with the new
   grammar and a few examples; keep the old one-liners too since they
   still work.

Steps 1–4 are naturally one PR (the type can't compile in an
intermediate state otherwise); 5 lands in the same PR per this repo's
existing practice of shipping tests with the feature, not after it.
