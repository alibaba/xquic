# XQUIC Harness

[AGENTS.md](../AGENTS.md) is the root instruction entry. Repository-owned
agent guidance lives here. Tool-specific discovery adapters may point at
these sources from ignored locations.

## Select context

```bash
ruby harness/scripts/context.rb --list
ruby harness/scripts/context.rb --skills
ruby harness/scripts/context.rb --task analysis --task test --path tests/case_test/tls/handshake.sh
```

`--list` shows task triggers and skill names. `--skills` adds skill paths
and descriptions from frontmatter. A query selects matching modules by path
and discloses:

- `read`: required documents and selected skills for the chosen task or path.
  Read their applicable sections and follow links under the stated condition.
- `references`: supporting contracts, sources, or tests to choose by behavior.
- `validation`: scope hints and registered tests for the selected paths.
- `update_when`: owners to update when the named condition occurs.

Query an initial symptom by task, then query the resulting paths. Unknown
task names and missing context files fail. Unmatched paths are explicit.
A task with `module_context: references` exposes module documents as optional
and suppresses module validation hints. A combined task that requires
module context takes precedence.
Apply the [validation rules](development/validation.md) before executing a
hint, especially the explicit full-suite gate.

## Ownership

| Location | Owns |
| --- | --- |
| [routing.yml](routing.yml) | Task, path, skill, and validation routing |
| [development/](development/) | Workflow and shared coding, validation, case ID, and delivery requirements |
| [spec/](spec/) | Architecture and module or protocol contracts |
| [skills/](skills/) | Task-specific procedures and triggers |
| [config/](config/) | Engineering configuration and the local run lifecycle |
| [decisions/](decisions/) | Accepted rationale |
| [scripts/](scripts/) | Deterministic selection and consistency checks |

Keep one authority per rule. Link to it from downstream procedures. For module
behavior, record ownership, lifetime, invariants, and relevant tests using
source, public headers, and the governing protocol. Shared paths should expose
potentially relevant contracts as references. Dedicated paths should disclose
their owning contract directly. Use a submodule for context-only grouping and
a feature for public validation profiles. Register specifications in a
`read` or `references` list. Required glob patterns must match the tree.

Use prose links to identify the action or decision that requires the target.
For protocol rules, link to the exact RFC or implemented draft revision and
the applicable section. Give examples and historical material a named purpose.

Public harness content should work without private state. Keep private
context in ignored `harness/private/`. Local adapters may point to this harness
but cannot supply required public steps. Resolve contributor-owned remotes and
workspace locations from Git or the user request. Keep personal forks and
absolute home paths out of public procedures. The
[run-state contract](config/run-state.md) governs local evidence.

## Maintain and verify

Select `harness` when changing this structure. Fix recurring friction in
the owning rule, route, skill, or check. Real workflow walkthroughs guide
route design. Keep deterministic regressions focused on reusable behavior.

```bash
bash harness/scripts/xqc_harness_check.sh
ruby tests/harness/harness_test.rb
```

Run the same checks under `LC_ALL=C LANG=C RUBYOPT=-EUS-ASCII`. The regression
suite runs the real C formatter. Use `clang-format` 18 on `PATH` or set
`CLANG_FORMAT` to its executable. The static
gate checks references, skill metadata, paths, CMake and CUnit registrations,
and endpoint case ownership in discovery mode. Product validation uses
`scripts/validate.sh`. Endpoint operations are documented with the
[runner](../tests/case_test/README.md).
