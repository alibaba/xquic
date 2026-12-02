# Coding and Documentation

## C Style

Apply the XQUIC rules below. For formatting cases they do not cover, consult
the [Nginx code style](https://nginx.org/en/docs/dev/development_guide.html#code_style).

- Limit lines to 80 columns. Use four spaces for indentation. Keep tabs and
  trailing whitespace out of changed lines. Separate list elements with spaces.
- Prefix macro names with `xqc_`, `XQC_`, or a more specific prefix. Use
  uppercase for constants and lowercase for parameterized and initializer macros.
- Use block comments. Start a multi-line comment with `/*` on its own line,
  prefix each content line with ` *`, and end with ` */` on its own line.
  Single-line comments use `/* comment */`.
- Declare prototypes for functions, including static functions, with argument
  names. Indent continuation lines one level in long prototypes.
- Start the function name on a new line in a definition. Put the function's
  opening and closing braces on separate lines and indent its body.
- Put the opening parenthesis directly after a function name. Align wrapped
  call arguments with the first argument. If that alignment is impossible,
  end the first continuation line at column 79.
- Put a space on either side of binary operators except `.` and `->`. Keep
  unary operators and subscripts adjacent to their operands. Prefer wrapping
  long expressions at a binary operator, aligned with the expression start.
- Put one space between `if` and its condition. Place the opening brace on
  the same line, or on a separate line for a multi-line condition. Put the
  closing brace on its own line, optionally followed by `else if` or `else`.
  Usually leave an empty line before the `else if` or `else` part. Apply the
  same formatting conventions to `do` and `while` loops.
- Put one space between `switch` and its condition. Put the opening brace on
  the same line and the closing brace on its own line. Align `case` with `switch`.

## Static Check

Run the check against the recorded task base before delivery:

```bash
ruby harness/scripts/check_c_style.rb <base-sha>
```

The check reports `third_party/` paths present in the Git diff. For added and
modified C and header lines, it enforces the
[formatter configuration](../../.clang-format), 80 columns, whitespace, and
block-comment syntax. It checks the working tree against the given commit and
reports diagnostics without rewriting files. Include newly created C and header
files in the Git diff with `git add -N` or staging.

Put `clang-format` on `PATH` or set `CLANG_FORMAT` to its executable. A diff
with changed C lines requires the formatter. Use the C style rules above to
review prototypes, macro names, and other conventions outside its checks.

## Purpose

Documentation should preserve context that remains useful after the current
task. Avoid progress notes, issue-specific narration, repeated command output,
or summaries that can be regenerated from nearby code.

## What To Write

- Record behavior contracts, boundaries, commands, validation obligations, and
  decisions that future agents or maintainers must know.
- Prefer links to canonical sources over copied tables or duplicated maps.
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
must not be required for ordinary public tasks.

## Review Checklist

- The new text has a durable reader.
- Its path matches its normative, informative, or decision role.
- It does not duplicate manifest routing or validation tables.
- It does not encode a one-off task, issue, branch, or local environment.
- Relative links and referenced commands still resolve.
