# Coding and Documentation

## C Style

Apply the XQUIC rules below. For formatting cases they do not cover, consult
the [Nginx code style](https://nginx.org/en/docs/dev/development_guide.html#code_style).

- Limit lines to 80 columns. Use four spaces for indentation. Keep tabs and
  trailing whitespace out of changed lines. Separate list elements with spaces.
- Prefix macro names with `xqc_`, `XQC_`, or a more specific prefix. Use
  uppercase for constants and lowercase for parameterized and initializer macros.
- Use block comments. Start a multi-line comment with `/*` on its own line
  or `/**` for API documentation,
  prefix each content line with ` *`, and end with ` */` on its own line.
  Single-line comments use `/* comment */`.
- Declare prototypes for functions, including static functions, with argument
  names. Indent continuation lines one level in long prototypes.
- Start the function name on a new line in a definition. Put the function's
  opening and closing braces on separate lines and indent its body.
- Put one member on each declaration line in a structure or union. Align
  member names in consecutive declaration groups. Follow the surrounding
  type declarations when aligning columns across records in the same file.
- Put the opening parenthesis directly after a function name. Align wrapped
  call arguments with the first argument. If that alignment is impossible,
  end the first continuation line at column 79.
- Put a space on either side of binary operators except `.` and `->`. Keep
  unary operators and subscripts adjacent to their operands. Prefer wrapping
  long expressions at a binary operator, aligned with the expression start.
- Use braced bodies for `if`, `else`, `for`, `do`, and `while`. Put one space
  between `if` and its condition. Place the opening brace on
  the same line, or on a separate line for a multi-line condition. Put the
  closing brace on its own line, optionally followed by `else if` or `else`.
  Usually leave an empty line before the `else if` or `else` part. Apply the
  same formatting conventions to `do` and `while` loops.
- Put one space between `switch` and its condition. Put the opening brace on
  the same line and the closing brace on its own line. Align `case` with `switch`.
- Write the formats of `xqc_log()`, `xqc_sprintf()` and the other functions
  and macros that pass a format to `xqc_vsprintf()` in its grammar, which the
  comment above it in `src/common/xqc_str.c` lists, not in printf's: `%ud`
  for `unsigned int`, `%ui` for `uint64_t`, `%uz` for `size_t`, and `%L`
  for `int64_t`. Pass each argument with the type that its conversion reads.

## CUnit Naming

Name a CUnit callback `void xqc_test_<module>_<scenario>(void)` with lowercase
letters, digits, and underscore-separated words. Choose a test suite name
that identifies the module. Put new suites in module-specific
`xqc_<module>_test.c` and `.h` files, add the source to the `run_tests` target,
and register the callback in `tests/unittest/main.c`. Keep existing CUnit
labels stable for callers such as `XQC_TEST_NAME`.

## Static Check

Run the check against the recorded task base before delivery:

```bash
ruby harness/scripts/check_c_style.rb <base-sha>
```

The check reads the working tree against the given commit. It reports changed
`third_party/` paths, violations in added or modified C and header lines, and
formatting in a consecutive member group touched by the diff. It reports
diagnostics without rewriting files. Include newly created C and header files
in the Git diff with `git add -N` or staging.

Use `clang-format` 18, as in CI, or set `CLANG_FORMAT` to its executable. A
diff with changed C lines and the [Harness regression suite](validation.md#harness-checks)
require the formatter. The C check verifies its major version before formatting.

| Rule | Check |
| --- | --- |
| Indentation, braces and keyword spacing, function layout, operators and wrapping | [clang-format configuration](../../.clang-format) on the selected lines. |
| One member per line and alignment | Source check for ordinary `struct`/`union` definitions and `clang-format` for touched consecutive declaration groups. Consistent padding can preserve the file's member columns. Review macro-generated or attributed declarations and alignment across records. |
| Line width, tabs, trailing whitespace, comments | Script checks changed lines for `//` and ordinary multiline block-comment layout. Review wording and line-spliced macro comments. |
| CUnit callback names and signatures | Check added or changed literal registrations and locate their `void callback(void)` definitions. An unrecognized changed registration is reported. Review suite and file naming, scenario descriptions, and whether unregistered functions are intended as tests. |
| Macro namespace and intent, general function prototypes and argument names | Review the C source and applicable build variants. |
| Blank line before `else`, exceptional call wrapping, and exact RFC relevance | Review the change in context. |
| Vendored paths | Git diff rejects `third_party/` changes. |
| `xqc_vsprintf()` formats | The [Harness check](validation.md#harness-checks) runs the [log format check](../scripts/check_log_format.rb) on every C file: it reads the modifiers and conversions from `xqc_vsprintf()` and reports a conversion that it prints as text, printf syntax such as `%zu` or `%lld`, a format that ends inside a conversion, a part that is not a string literal, such as `PRIu64`, and an integer constant or a cast to another type as the `size_t` length of `%*s`. Review that each conversion reads the type of its argument. |

## Purpose

Documentation should preserve context that remains useful after the current
task. Avoid progress notes, issue-specific narration, repeated command output,
or summaries that can be regenerated from nearby code.

## What To Write

- Record behavior contracts, boundaries, commands, validation obligations, and
  decisions that future agents or maintainers must know.
- Keep one authority per rule. Link to the owning document from the action or
  decision that needs it. Give examples and historical material a specific purpose.
- Use fenced `bash check` for Bash examples the static gate should check with
  `bash -n`. Use plain `bash` for illustrative snippets with shell placeholders.
- For module behavior, record ownership, lifetime, invariants, and relevant
  tests from source, public headers, and the governing protocol. Cite the exact
  RFC or implemented draft revision and applicable section for protocol rules.
- Keep path, module, docs, tests, and feature-gate routing in
  `harness/routing.yml`.
- Put behavior contracts in `harness/spec/` and shared development
  requirements in `harness/development/`.
- Put harness navigation in the [harness index](../README.md#ownership).
- Keep design rationale under `harness/decisions/`. Reflect any ongoing
  requirement created by a decision in the owning specification.

## Authority

- Classify content by semantic role rather than intended reader or tool.
- Specifications may define requirements and are the source of truth for their
  scope.
- Informative documents explain or navigate existing sources and must not
  introduce independent requirements.
- Decision records explain why a design was chosen; they do not replace the
  resulting specification.
- Update stale informative text when it differs from the owning specification.

## Comments

- Add implementation comments only for non-obvious invariants, protocol rules,
  lifetime constraints, or compatibility requirements.
- For protocol behavior, cite the exact RFC or draft section in a test or a
  nearby implementation comment when it materially explains the invariant.
- Do not comment mechanics that are clear from the code.

For comment-only changes, use the [documentation validation rules](validation.md#required-coverage-contract).

## Public And Private Context

Committed docs are public/open unless explicitly marked as templates. Private
or environment-specific context belongs under ignored `harness/private/` and
must not be required for ordinary public tasks. Local adapters may link to the
public Harness. Keep all required public steps in the repository's public
guidance. Resolve contributor-owned remotes and workspace locations from Git
or the user request. Keep personal forks and absolute home paths out of public
procedures.

## Review Checklist

- The new text has a durable reader.
- Its path matches its normative, informative, or decision role.
- It does not duplicate manifest routing or validation tables.
- It does not encode a one-off task, issue, branch, or local environment.
- Relative links resolve to their files and Markdown anchors. Marked Bash
  examples pass syntax checks. Verify that referenced commands are available.
