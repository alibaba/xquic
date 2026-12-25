---
name: xquic-release-notes
description: Draft bilingual XQUIC release notes from a verified Git range. Use when preparing release summaries, contributor credits, PR links and upgrade guidance.
---

# XQUIC Release Notes

Prepare Markdown for review. Tagging and publishing are separate tasks.

## Verify the range

1. Refresh the requested remote branch and tags. Check the remote default
   branch if the requested branch is absent and disclose any substitution.
2. Verify the previous published release and resolve both endpoints to commit
   SHAs. Use the release tag as the exclusive lower bound unless the requester
   specifies another boundary. Check ancestry and report the range and count.
3. Inspect the entire range, including commit bodies and relevant diffs.
   For example, with `previous` and `head` set to the verified refs:

   ```bash
   git merge-base --is-ancestor "$previous" "$head"
   git rev-list --count "$previous..$head"
   git log --format='%h%x09%an%x09%ae%x09%s' "$previous..$head"
   git diff "$previous" "$head" -- include/
   ```

4. Extract PR numbers from subjects such as `(#123)`. Match author identities
   by email and verify GitHub handles against commit or PR metadata. Preserve
   the visible name when uncertain and disclose uncertainty outside the draft.

## Group changes

Group by reader impact across modules. Cover every meaningful change and
contributor. Order items by new capabilities, behavior and protocol fixes,
validation and workflow improvements, then documentation and cleanup.
Use `[+]` for new capabilities, `[~]` for behavior changes and fixes, and
`[=]` for maintenance. Explain the affected scope and link supporting PRs.

## Compatibility Notes

Check public headers, defaults, callback contracts, negotiation and build
requirements against the previous release. When an upgrade affects existing
users, add a short section after Changes in each language. State who is
affected, what changed and what to do. Omit the section when no impact is
verified. Keep optional features with unchanged defaults in Changes.

- Public struct layout changed. Identify the type and rebuild dependent binaries.
- Callback data expires on return. Copy it before returning if retained.
- A new default limit can close connections. Give the threshold, failure
  behavior and configuration option.

## Output

Use separate Chinese and English sections. Use the requested version or
mark it pending. Keep numbered items, contributors, PR links and any
compatibility guidance aligned across languages. Verify both sections against
the full log before delivery.

```text
【版本】XQUIC V<version>

Changes

1. [+] 模块：说明变化及影响范围。Contributor：@author（[#123](https://github.com/alibaba/xquic/pull/123)）

Compatibility Notes（兼容性说明）

- 受影响的用户、变化和升级操作。

Version: XQUIC V<version>

Changes

1. [+] Module: Describe the change and its impact. Contributor: @author ([#123](https://github.com/alibaba/xquic/pull/123))

Compatibility Notes

- Affected users, change and upgrade action.
```
