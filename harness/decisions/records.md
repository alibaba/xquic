# Harness Decision Records

## ADR-H001: Public harness and optional private context

Repository instructions are shared across contributors and tools. Keep the
public harness portable and put optional environment material in ignored
`harness/private/`. The [context rules](../development/coding.md#public-and-private-context) define
the current boundaries.

## ADR-H002: Select context by task and path

Duplicating procedures across startup, prose maps, and scripts increased
drift. Keep startup short and maintain the machine route in
[routing.yml](../routing.yml). Use task and path selection to disclose
required documents, references, and skill triggers progressively.

## ADR-H003: Keep resumable evidence independent of builds

Build cleanup can discard compiler and test outputs while work is still
active. Save task state or review evidence needed after cleanup using the
[local state contract](../config/run-state.md). Promote verified reusable
conclusions to their owning source.

## ADR-H004: Keep Git and PR skills purpose-bound

Branch publication, PR formatting, readiness review, comment fixes, and CI
diagnosis interact with different inputs and permissions. Keep their triggers
separate. The [delivery gate](../development/delivery.md) owns PR requirements.

## ADR-H005: Assign authority by document meaning

Audience and load order can change independently of authority. A module
contract needs one owner even when referenced by several tasks. Keep
accepted rationale here and link the applicable rule in the
[documentation authority guide](../development/coding.md#authority).

## ADR-H006: Derive contributor configuration from Git

Remote names, writable forks, usernames, and workspace locations vary.
Infer them from current Git state and the request. A public repository
identifier can identify upstream evidence; it does not choose where to push.
The [safe-push skill](../skills/xquic-safe-push/SKILL.md) owns the operation.

## ADR-H007: Route endpoint cases through native groups

Native groups own registration, stable ports and work directories. This
supports parallel operation with per-case evidence and avoids a second
case registry. [Endpoint operations](../../tests/case_test/README.md) explain
discovery, selected execution, and failure reporting.
