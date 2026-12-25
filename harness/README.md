# XQUIC Harness

[AGENTS.md](../AGENTS.md) is the root instruction entry. Repository-owned
agent guidance lives here. Tool-specific discovery adapters may point at
these sources from ignored locations.

## Select context

```bash check
ruby harness/scripts/context.rb --list
ruby harness/scripts/context.rb --skills
ruby harness/scripts/context.rb --task analysis --task test --path tests/case_test/tls/handshake.sh
```

`--list` shows task triggers and skill names. `--skills` adds skill paths
and descriptions from frontmatter. A query selects matching modules by path
and discloses:

- `read`: required context from the selected tasks, matching paths, and skills.
  A code query includes shared development rules and any required module
  contract. Read the applicable sections of each file once.
- `references`: candidate sources to consult when relevant or when a
  [change rule](../AGENTS.md#change-rules) requires one, such as the nearest
  contract for a comment edit.
- `validation`: commands from selected tasks, followed by path-specific hints and registered tests. Choose the level and
  required checks under the [validation rules](development/validation.md).
- `update_when`: documents or configuration to update when the named condition occurs.

Query an initial symptom by task, then query the resulting paths. Unknown
task names and missing context files fail. Unmatched paths are explicit.
When every selected task sets `module_context: references`, path-required
documents are returned under `references` and path validation hints are
omitted. Combining with another task restores path-required reads and hints.

## Ownership

The [root source index](../AGENTS.md#sources-of-truth) lists directory ownership.
Use the [documentation rules](development/coding.md#authority) when assigning
authority and the [context rules](development/coding.md#public-and-private-context)
when deciding what to publish.

Shared paths should expose potentially relevant contracts as references.
Dedicated paths should disclose their owning contract directly. Use a submodule
for context-only grouping and a feature for public validation profiles.
Register specifications in a `read` or `references` list. Required glob
patterns must match the tree.

## Maintain and verify

Select `harness` when changing this structure. Fix recurring friction in
the owning rule, route, skill, or check. Real workflow walkthroughs guide
route design. Keep deterministic regressions focused on reusable behavior.

Select `validate` for scripted static checks, `test` for runtime evidence and
`pr-review` for the final review of a published code PR.
Select `release-notes` to draft bilingual release notes from a verified Git range.
Use the [Harness check commands](development/validation.md#harness-checks),
the [product validation entry point](development/validation.md#entry-point),
and the [local run-state contract](config/run-state.md) for evidence.
